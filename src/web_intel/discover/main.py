"""``discover`` engine: AI readiness and well-known site files.

For every target (a domain or an http(s) URL) these files are fetched from its origin:

* ``/robots.txt``: ``Sitemap:`` directives and the effective rules for well-known AI crawlers;
* ``/llms.txt`` and ``/llms-full.txt``: title, summary, ``##`` sections and link count;
* ``/.well-known/security.txt`` (``/security.txt`` when that is not found): RFC 9116 fields;
* ``/ads.txt`` and ``/humans.txt``: number of non-comment lines.

HTTP 404 / 410, and HTML pages served with a 2xx status ("soft 404"), are ``found: false``.
Transport errors, blocked redirects and parser failures are recorded in ``errors`` (keyed by
section) and never stop the other probes or the batch. Invalid and blocked targets
(``errors.target``) are never fetched.

AI crawler rules: a crawler's own ``User-agent`` group(s) win over ``User-agent: *``; the
longest matching ``Allow`` / ``Disallow`` rule for ``/`` decides (``Allow`` wins ties; an
empty ``Disallow`` restricts nothing). Each crawler is ``blocked``, ``allowed`` (named in its
own group and not blocked) or ``unspecified``. ``policy`` is ``block_all`` (every listed
crawler blocked), ``partial_block`` (some), ``allow`` (none blocked, at least one explicitly
allowed) or ``unspecified``.
"""
from __future__ import annotations

import functools
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit

from ..dns.main import normalize_domain
from ..netguard import blocked_url_reason
from .client import FetchResult, Transport, default_transport, describe_error, fetch

Record = Dict[str, Any]
NowArg = Union[datetime, Callable[[], datetime], None]

log = logging.getLogger(__name__)

AI_CRAWLERS: Tuple[str, ...] = (
    'GPTBot', 'ChatGPT-User', 'OAI-SearchBot', 'ClaudeBot', 'anthropic-ai',
    'Google-Extended', 'PerplexityBot', 'CCBot', 'Bytespider', 'Applebot-Extended',
)
POLICIES: Tuple[str, ...] = ('block_all', 'partial_block', 'allow', 'unspecified')
SECTION_KEYS: Tuple[str, ...] = ('robots', 'llms', 'llmsFull', 'securityTxt', 'adsTxt', 'humansTxt')
MAX_CONCURRENCY = 16
NOT_FOUND_STATUSES = frozenset({404, 410})

SECURITY_FIELDS = {
    'contact': 'contact', 'expires': 'expires', 'encryption': 'encryption', 'policy': 'policy',
    'canonical': 'canonical', 'acknowledgments': 'acknowledgments', 'acknowledgements': 'acknowledgments',
    'preferred-languages': 'preferredLanguages', 'hiring': 'hiring',
}
SECURITY_LIST_KEYS: Tuple[str, ...] = ('contact', 'encryption', 'policy', 'canonical', 'acknowledgments',
                                       'preferredLanguages', 'hiring')

_HEADING_RE = re.compile(r'^(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$')
_LINK_RE = re.compile(r'(?<!!)\[[^\]\n]*\]\([ \t]*[^)\s]+(?:[ \t]+"[^"\n]*")?[ \t]*\)')
_ISO_RE = re.compile(r'^(\d{4}-\d{2}-\d{2})(?:[Tt ](\d{2}:\d{2})(:\d{2})?(\.\d+)?)?[ \t]*([Zz]|[+-]\d{2}:?\d{2})?$')
_HTML_STARTS = ('<!doctype html', '<html', '<head', '<body')


# --------------------------------------------------------------------------- input


def normalize_target(target: Any) -> str:
    """Return the ``scheme://host[:port]`` origin of one target.

    ``example.com`` -> ``https://example.com``; ``http://Example.com:8080/a?b`` ->
    ``http://example.com:8080``. Hosts are lower-cased and IDNs punycoded. Raises
    ``ValueError`` for empty input, non-http(s) schemes, credentials and invalid hosts.
    """
    text = target.strip() if isinstance(target, str) else ''
    if not text:
        raise ValueError('empty target')
    if '://' in text:
        scheme = text.split('://', 1)[0].lower()
        if scheme not in ('http', 'https'):
            raise ValueError(f'only http(s) URLs are allowed: {text!r}')
        value = text
    else:
        scheme, value = 'https', 'https://' + text
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError as exc:
        raise ValueError(f'malformed URL: {text!r}') from exc
    if '@' in parts.netloc:
        raise ValueError(f'credentials in URLs are not allowed: {text!r}')
    if not host:
        raise ValueError(f'no host in {text!r}')
    host = normalize_domain(host)
    netloc = f'[{host}]' if ':' in host else host
    if port is not None:
        netloc = f'{netloc}:{port}'
    return f'{scheme}://{netloc}'


def _resolve_now(now: NowArg = None) -> datetime:
    value = now() if callable(now) else now
    if value is None:
        value = datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# --------------------------------------------------------------------------- robots.txt


def parse_robots(text: str) -> Dict[str, Any]:
    """Parse robots.txt into ``{'groups': [{'agents': [...], 'rules': [(allow, path)]}], 'sitemaps': [...]}``.

    Agent names are lower-cased product tokens (``GPTBot/1.1`` -> ``gptbot``); consecutive
    ``User-agent`` lines share one group; ``Sitemap:`` URLs are de-duplicated in order.
    """
    groups: List[Dict[str, Any]] = []
    sitemaps: List[str] = []
    current: Optional[Dict[str, Any]] = None
    in_agent_lines = False
    for raw in (text or '').splitlines():
        line = raw.split('#', 1)[0].strip()
        if ':' not in line:
            continue
        field, value = line.split(':', 1)
        field, value = field.strip().lower(), value.strip()
        if field == 'sitemap':
            if value and value not in sitemaps:
                sitemaps.append(value)
            continue
        if field in ('user-agent', 'useragent'):
            if current is None or not in_agent_lines:
                current = {'agents': [], 'rules': []}
                groups.append(current)
            token = value.split('/', 1)[0].strip().lower()
            if token:
                current['agents'].append(token)
            in_agent_lines = True
            continue
        in_agent_lines = False
        if field in ('allow', 'disallow') and current is not None:
            current['rules'].append((field == 'allow', value))
    return {'groups': groups, 'sitemaps': sitemaps}


@functools.lru_cache(maxsize=512)
def _rule_regex(pattern: str) -> 're.Pattern[str]':
    anchored = pattern.endswith('$')
    body = pattern[:-1] if anchored else pattern
    return re.compile('.*'.join(re.escape(part) for part in body.split('*')) + ('$' if anchored else ''))


def is_path_disallowed(rules: Sequence[Tuple[bool, str]], path: str = '/') -> bool:
    """RFC 9309 evaluation: the longest matching rule wins, ``Allow`` wins ties."""
    best: Optional[Tuple[int, bool]] = None
    for allow, pattern in rules:
        if not pattern:
            continue
        if _rule_regex(pattern).match(path):
            key = (len(pattern), bool(allow))
            if best is None or key > best:
                best = key
    return best is not None and not best[1]


def evaluate_ai_crawlers(groups: Sequence[Mapping[str, Any]]) -> Record:
    """Summarise robots.txt groups for :data:`AI_CRAWLERS` (rules in the module docstring)."""
    wildcard = [group for group in groups if '*' in group['agents']]
    wildcard_block = bool(wildcard) and is_path_disallowed([rule for g in wildcard for rule in g['rules']])
    bots: Dict[str, str] = {}
    for bot in AI_CRAWLERS:
        own = [group for group in groups if bot.lower() in group['agents']]
        if own:
            disallowed = is_path_disallowed([rule for g in own for rule in g['rules']])
            bots[bot] = 'blocked' if disallowed else 'allowed'
        else:
            bots[bot] = 'blocked' if wildcard_block else 'unspecified'
    blocked = [bot for bot in AI_CRAWLERS if bots[bot] == 'blocked']
    allowed = [bot for bot in AI_CRAWLERS if bots[bot] == 'allowed']
    if len(blocked) == len(AI_CRAWLERS):
        policy = 'block_all'
    elif blocked:
        policy = 'partial_block'
    elif allowed:
        policy = 'allow'
    else:
        policy = 'unspecified'
    return {'blocked': blocked, 'allowed': allowed, 'wildcardDisallowAll': wildcard_block,
            'policy': policy, 'bots': bots}


# --------------------------------------------------------------------------- llms.txt


def parse_llms(text: str) -> Record:
    """``title`` (first ``# `` heading), ``summary`` (first ``>`` block), ``sections`` (``## ``) and ``linkCount``.

    Fenced code blocks are skipped; image links (``![alt](src)``) are not counted.
    """
    title: Optional[str] = None
    summary: List[str] = []
    summary_state = 0  # 0: not seen yet, 1: collecting, 2: done
    sections: List[str] = []
    links = 0
    fence: Optional[str] = None
    for raw in (text or '').splitlines():
        stripped = raw.strip()
        if fence:
            if stripped.startswith(fence):
                fence = None
            continue
        if stripped.startswith(('```', '~~~')):
            fence = stripped[:3]
            continue
        if stripped.startswith('>'):
            if summary_state < 2:
                summary_state = 1
                summary.append(stripped[1:].strip())
        elif summary_state == 1:
            summary_state = 2
        heading = _HEADING_RE.match(stripped)
        if heading:
            level, name = len(heading.group(1)), heading.group(2).strip()
            if level == 1 and title is None and name:
                title = name
            elif level == 2 and name:
                sections.append(name)
        links += len(_LINK_RE.findall(raw))
    return {'title': title, 'summary': ' '.join(part for part in summary if part) or None,
            'sections': sections, 'linkCount': links}


# --------------------------------------------------------------------------- security.txt


def parse_iso8601(text: Any) -> Optional[datetime]:
    """Parse an ISO-8601 / RFC 3339 date or date-time (``Z`` or offsets; naive means UTC)."""
    match = _ISO_RE.match(str(text or '').strip())
    if not match:
        return None
    date, hours_minutes, seconds, fraction, tz = match.groups()
    value = f'{date}T{hours_minutes or "00:00"}{seconds or ":00"}'
    if fraction:
        value += '.' + (fraction[1:] + '000000')[:6]
    try:
        parsed = datetime.fromisoformat(value)
        if tz and tz not in ('Z', 'z'):
            digits = tz[1:].replace(':', '')
            offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            return parsed.replace(tzinfo=timezone(-offset if tz[0] == '-' else offset))
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _strip_pgp(text: str) -> Tuple[str, bool]:
    """Return the cleartext of an OpenPGP-signed message (dash-escaping undone) and whether it was signed."""
    if '-----BEGIN PGP SIGNED MESSAGE-----' not in text:
        return text, False
    lines: List[str] = []
    state = 'before'
    for line in text.splitlines():
        if state == 'before':
            if line.startswith('-----BEGIN PGP SIGNED MESSAGE-----'):
                state = 'armor'
        elif state == 'armor':
            if not line.strip():
                state = 'body'
        elif line.startswith('-----BEGIN PGP SIGNATURE-----'):
            break
        else:
            lines.append(line[2:] if line.startswith('- ') else line)
    return '\n'.join(lines), True


def parse_security_txt(text: str, now: NowArg = None) -> Record:
    """RFC 9116 fields as lists; ``expires`` is the first ``Expires`` value and ``expired`` is set
    only when it parses as ISO-8601 (``True`` when it lies before ``now``)."""
    body, signed = _strip_pgp(text or '')
    fields: Record = {key: [] for key in SECURITY_LIST_KEYS}
    expires: Optional[str] = None
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or ':' not in line:
            continue
        name, value = line.split(':', 1)
        key, value = SECURITY_FIELDS.get(name.strip().lower()), value.strip()
        if not key or not value:
            continue
        if key == 'expires':
            if expires is None:
                expires = value
            continue
        fields[key].append(value)
    if expires is not None:
        fields['expires'] = expires
        parsed = parse_iso8601(expires)
        if parsed is not None:
            fields['expired'] = parsed < _resolve_now(now)
    if signed:
        fields['signed'] = True
    return fields


# --------------------------------------------------------------------------- ads.txt / humans.txt


def count_lines(text: str) -> int:
    """Number of non-empty lines that are not ``#`` comments."""
    return sum(1 for raw in (text or '').splitlines() if raw.strip() and not raw.strip().startswith('#'))


# --------------------------------------------------------------------------- sections


def looks_like_html(text: str) -> bool:
    return (text or '').lstrip()[:64].lower().startswith(_HTML_STARTS)


def is_found(resp: Optional[FetchResult]) -> bool:
    return resp is not None and 200 <= resp.status < 300 and not looks_like_html(resp.text)


def is_not_found(resp: Optional[FetchResult]) -> bool:
    """404 / 410, or a 2xx HTML page standing in for a missing text file."""
    if resp is None:
        return False
    return resp.status in NOT_FOUND_STATUSES or (200 <= resp.status < 300 and looks_like_html(resp.text))


def _http_status(resp: Optional[FetchResult]) -> Optional[int]:
    return resp.status if resp is not None else None


def robots_section(resp: Optional[FetchResult]) -> Record:
    found = is_found(resp)
    parsed = parse_robots(resp.text) if found else {'groups': [], 'sitemaps': []}
    return {'found': found, 'httpStatus': _http_status(resp), 'sitemaps': parsed['sitemaps'],
            'aiCrawlers': evaluate_ai_crawlers(parsed['groups'])}


def llms_section(resp: Optional[FetchResult]) -> Record:
    section: Record = {'found': is_found(resp), 'httpStatus': _http_status(resp), 'bytes': 0, 'title': None,
                       'summary': None, 'sections': [], 'linkCount': 0, 'truncated': False}
    if section['found']:
        section.update(parse_llms(resp.text))
        section['bytes'] = len(resp.text.encode('utf-8'))
        section['truncated'] = bool(resp.truncated)
    return section


def security_section(resp: Optional[FetchResult], url: str, now: NowArg = None) -> Record:
    found = is_found(resp)
    fields = parse_security_txt(resp.text, now) if found else {}
    section: Record = {'found': found, 'url': resp.url if resp is not None else url,
                       'httpStatus': _http_status(resp), 'contact': fields.get('contact', [])}
    for key in ('expires', 'expired'):
        if key in fields:
            section[key] = fields[key]
    for key in SECURITY_LIST_KEYS[1:]:
        section[key] = fields.get(key, [])
    if fields.get('signed'):
        section['signed'] = True
    return section


def lines_section(resp: Optional[FetchResult]) -> Record:
    found = is_found(resp)
    return {'found': found, 'httpStatus': _http_status(resp), 'lineCount': count_lines(resp.text) if found else 0}


# --------------------------------------------------------------------------- run


def discover_target(target: Any, transport: Optional[Transport] = None, timeout: float = 15.0,
                    now: NowArg = None) -> Record:
    """Probe the well-known files of one target. Never raises.

    ``status`` is ``error`` when the target is invalid / blocked or no file could be fetched at
    all (every probe raised); otherwise ``ok``, with individual failures listed in ``errors``.
    """
    checked_at = _resolve_now(now)
    errors: Dict[str, str] = {}
    record: Record = {'target': target, 'origin': None, 'status': 'error', 'aiReadiness': None}
    record.update({key: None for key in SECTION_KEYS})
    record.update(errors=errors, checkedAt=_iso(checked_at))
    try:
        origin = normalize_target(target)
    except ValueError as exc:
        errors['target'] = f'invalid_target: {exc}'
        return record
    record['origin'] = origin
    reason = blocked_url_reason(origin)
    if reason:
        errors['target'] = f'blocked_target: {reason}'
        return record
    use_transport = transport or default_transport
    responded: List[str] = []

    def get(key: str, path: str) -> Optional[FetchResult]:
        url = origin + path
        try:
            result = fetch(url, use_transport, timeout)
        except Exception as exc:  # one failing file must never abort the target or the batch
            log.info('discover %s: %s failed: %s', target, url, exc)
            errors[key] = describe_error(exc)
            return None
        responded.append(url)
        return result

    log.info('discover: %s (origin=%s)', target, origin)
    robots = get('robots', '/robots.txt')
    llms = get('llms', '/llms.txt')
    llms_full = get('llmsFull', '/llms-full.txt')
    security_url = origin + '/.well-known/security.txt'
    security = get('securityTxt', '/.well-known/security.txt')
    if is_not_found(security):
        fallback = get('securityTxt', '/security.txt')
        if fallback is not None:
            security, security_url = fallback, origin + '/security.txt'
    ads = get('adsTxt', '/ads.txt')
    humans = get('humansTxt', '/humans.txt')

    builders = (
        ('robots', lambda: robots_section(robots)),
        ('llms', lambda: llms_section(llms)),
        ('llmsFull', lambda: llms_section(llms_full)),
        ('securityTxt', lambda: security_section(security, security_url, checked_at)),
        ('adsTxt', lambda: lines_section(ads)),
        ('humansTxt', lambda: lines_section(humans)),
    )
    for key, build in builders:
        try:
            record[key] = build()
        except Exception as exc:  # defensive: a parser bug must not lose the other sections
            log.warning('discover %s: cannot parse %s: %s', target, key, exc)
            errors.setdefault(key, f'parse_error: {type(exc).__name__}: {exc}'[:300])
            record[key] = {'found': False, 'httpStatus': None}

    robots_record = record['robots'] or {}
    record['aiReadiness'] = {
        'hasLlmsTxt': bool((record['llms'] or {}).get('found')),
        'hasLlmsFullTxt': bool((record['llmsFull'] or {}).get('found')),
        'hasRobotsTxt': bool(robots_record.get('found')),
        'hasSitemapDirective': bool(robots_record.get('sitemaps')),
        'hasSecurityTxt': bool((record['securityTxt'] or {}).get('found')),
        'aiCrawlerPolicy': (robots_record.get('aiCrawlers') or {}).get('policy', 'unspecified'),
    }
    record['status'] = 'ok' if responded else 'error'
    return record


def run_discover(targets: Sequence[Any], transport: Optional[Transport] = None, timeout: float = 15.0,
                 concurrency: int = 4, now: NowArg = None) -> List[Record]:
    """One record per target, in input order; ``concurrency`` targets (max 16) are probed in parallel."""
    items = list(targets)
    if not items:
        return []
    workers = max(1, min(int(concurrency or 1), MAX_CONCURRENCY, len(items)))

    def work(target: Any) -> Record:
        return discover_target(target, transport=transport, timeout=timeout, now=now)

    if workers == 1:
        return [work(target) for target in items]
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='web-intel-discover') as pool:
        return list(pool.map(work, items))
