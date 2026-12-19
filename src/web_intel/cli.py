"""Command-line interface: ``web-intel audit|discover|tech|rdap|dns|sitemap|rss|meta|mcp``.

``mcp`` runs a zero-dependency Model Context Protocol stdio server exposing the engines as tools.

``audit`` runs the ``tech``, ``dns`` and ``rdap`` engines (plus ``discover`` with ``--discover``)
for every target and merges them into one record per target; ``discover`` checks robots.txt AI-crawler rules, llms.txt,
security.txt, ads.txt and humans.txt of every target. Every other subcommand maps its arguments onto the input dict of one engine, runs it and writes
the resulting records as JSON (default), JSON Lines or flattened CSV to stdout or ``--out``.
Targets come from positional arguments and/or ``--targets-file`` (one per line, ``-`` reads
stdin). Per-target failures are reported as error records, not as a non-zero exit code.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from . import __version__
from .netguard import blocked_url_reason

Record = Dict[str, Any]
Transports = Mapping[str, Callable[..., Any]]

log = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

FORMATS = ('json', 'jsonl', 'csv')


class CliError(Exception):
    """Invalid input that aborts the command (exit code 2)."""


# --------------------------------------------------------------------------- engines


def run_tech(targets: Sequence[str], timeout: int = 15, concurrency: int = 8,
             transport: Optional[Callable[..., Any]] = None) -> List[Record]:
    """Detect the technology stack, security headers and contacts of each URL."""
    from .tech.main import run_detection

    raw = {
        'urls': list(targets),
        'requestTimeoutSecs': timeout,
        'maxConcurrency': concurrency,
        'maxUrls': max(1, min(len(targets), 5000)),
    }
    return run_detection(raw, transport=transport)


def run_rdap(queries: Sequence[str], timeout: int = 15,
             transport: Optional[Callable[[str], str]] = None,
             sleep: Optional[Callable[[float], None]] = None) -> List[Record]:
    """RDAP lookups; each free-form query is classified as a domain, IP/CIDR or ASN."""
    from .rdap.client import default_transport
    from .rdap.main import classify_query, run_lookups, validate_input

    buckets: Dict[str, List[str]] = {'domain': [], 'ip': [], 'autnum': []}
    invalid: List[Record] = []
    for query in queries:
        try:
            value, kind = classify_query(query)
        except ValueError as exc:
            invalid.append({'query': query, 'queryType': 'unknown', 'found': False,
                            'error': f'invalid_query: {exc}'})
            continue
        if value not in buckets[kind]:
            buckets[kind].append(value)
    if not any(buckets.values()):
        return invalid
    validated = validate_input({'domains': buckets['domain'], 'ips': buckets['ip'],
                                'asns': buckets['autnum']})
    use_transport = transport or (lambda url: default_transport(url, timeout=float(timeout)))
    return run_lookups(validated, transport=use_transport, sleep=sleep) + invalid


def run_dns(targets: Sequence[str], timeout: int = 15, concurrency: int = 4,
            transport: Optional[Callable[..., Any]] = None) -> List[Record]:
    """DNS-over-HTTPS lookups (A/AAAA/MX/TXT/NS/CNAME + DMARC) with SPF / email-provider enrichment."""
    from .dns.main import run_lookups

    return run_lookups(targets, transport=transport, timeout=float(timeout), concurrency=concurrency)


def run_sitemap(targets: Sequence[str], max_results: int = 500, max_depth: int = 3, timeout: int = 15,
                transport: Optional[Callable[..., Any]] = None,
                sleep: Optional[Callable[[float], None]] = None) -> List[Record]:
    """Extract URLs from robots.txt and (nested) sitemaps."""
    from .sitemap.client import SitemapClientError
    from .sitemap.main import run_scrape

    raw = {
        'startUrls': list(targets),
        'maxResults': max_results,
        'maxDepth': max_depth,
        'requestTimeoutSecs': timeout,
    }
    try:
        return run_scrape(raw, transport=transport, sleep=sleep)
    except SitemapClientError as exc:
        if exc.kind == 'invalid_input':
            raise CliError(str(exc)) from exc
        # Every start URL failed: report the collected error records instead of crashing.
        records = list(getattr(exc, 'records', None) or [])
        return records or [exc.to_record()]


def run_rss(targets: Sequence[str], max_items: int = 50, timeout: int = 15,
            transport: Optional[Callable[..., Any]] = None,
            sleep: Optional[Callable[[float], None]] = None) -> List[Record]:
    """Scrape RSS / Atom / JSON feeds (HTML pages are auto-discovered)."""
    from .rss.main import run_scrape

    raw = {
        'feedUrls': list(targets),
        'maxItemsPerFeed': max_items,
        'maxTotalItems': max(500, min(20000, max_items * max(1, len(targets)))),
        'requestTimeoutSecs': timeout,
    }
    return run_scrape(raw, transport=transport, sleep=sleep)


def run_discover(targets: Sequence[str], timeout: int = 15, concurrency: int = 4,
                 transport: Optional[Callable[..., Any]] = None, now: Any = None) -> List[Record]:
    """AI readiness: robots.txt AI crawlers, llms.txt, llms-full.txt, security.txt, ads.txt, humans.txt."""
    from .discover.main import run_discover as discover

    return discover(targets, transport=transport, timeout=float(timeout), concurrency=concurrency, now=now)


def run_meta(targets: Sequence[str], timeout: int = 15, concurrency: int = 8,
            transport: Optional[Callable[..., Any]] = None) -> List[Record]:
    """Structured page metadata & B2B key-page extraction (OpenGraph, JSON-LD, headings, pricing/careers/...)."""
    from .meta.main import run_lookups

    return run_lookups(targets, timeout=timeout, concurrency=concurrency, transport=transport)


# --------------------------------------------------------------------------- audit

AUDIT_ENGINES = ('tech', 'dns', 'rdap')
PROFILE_ENGINES = AUDIT_ENGINES + ('discover',)
MAX_AUDIT_CONCURRENCY = 16
EngineResult = Tuple[Optional[Record], Optional[str]]


def _no_sleep(_seconds: float) -> None:
    return None


def normalize_audit_target(target: Any) -> Tuple[str, str]:
    """Return ``(url, domain)`` for one ``audit`` target.

    A bare domain (or IP) becomes ``https://<host>``; an explicit ``http://`` or ``https://``
    URL is kept as given. ``domain`` is the lower-case, punycoded host without port or path.
    Raises ``ValueError`` for empty input, other schemes or hosts that are not valid names.
    """
    from .dns.main import normalize_domain

    text = target.strip() if isinstance(target, str) else ''
    if not text:
        raise ValueError('empty target')
    explicit = '://' in text
    if explicit and text.split('://', 1)[0].lower() not in ('http', 'https'):
        raise ValueError(f'only http(s) URLs are allowed: {text!r}')
    domain = normalize_domain(text)
    if explicit:
        return text, domain
    return (f'https://[{domain}]' if ':' in domain else f'https://{domain}'), domain


def _rdap_candidates(domain: str) -> List[str]:
    """``www.example.com`` -> ``["www.example.com", "example.com"]``; IPs are looked up as-is."""
    from .netguard import parse_ip

    if parse_ip(domain) is not None:
        return [domain]
    labels = domain.split('.')
    return ['.'.join(labels[index:]) for index in range(max(1, len(labels) - 1))]


def _audit_tech(url: str, timeout: int, transport: Optional[Callable[..., Any]]) -> EngineResult:
    records = run_tech([url], timeout=timeout, concurrency=1, transport=transport)
    if not records:
        return None, 'no_result'
    record = records[0]
    if record.get('status') == 'error':
        message = record.get('errorMessage') or ''
        return record, f"{record.get('errorCategory') or 'error'}: {message}".rstrip(': ')
    return record, None


def _audit_dns(domain: str, timeout: int, transport: Optional[Callable[..., Any]]) -> EngineResult:
    records = run_dns([domain], timeout=timeout, concurrency=1, transport=transport)
    if not records:
        return None, 'no_result'
    record = records[0]
    return record, record.get('error') or None


def _audit_rdap(domain: str, timeout: int, transport: Optional[Callable[..., Any]]) -> EngineResult:
    """RDAP for the host, falling back to parent domains while the registry says ``not_found``."""
    record: Optional[Record] = None
    for candidate in _rdap_candidates(domain):
        records = run_rdap([candidate], timeout=timeout, transport=transport, sleep=_no_sleep)
        record = records[0] if records else None
        if record is None or record.get('found') or record.get('error') != 'not_found':
            break
    if record is None:
        return None, 'no_result'
    if record.get('found'):
        return record, None
    return record, record.get('error') or 'not_found'


def _audit_discover(url: str, timeout: int, transport: Optional[Callable[..., Any]]) -> EngineResult:
    """AI readiness of the target origin; a ``status: error`` record (nothing reachable) is a failure."""
    records = run_discover([url], timeout=timeout, concurrency=1, transport=transport)
    if not records:
        return None, 'no_result'
    record = records[0]
    if record.get('status') == 'error':
        details = record.get('errors')
        message = ''
        if isinstance(details, Mapping):
            message = '; '.join(f'{key}: {value}' for key, value in details.items())
        return record, message or 'error'
    return record, None


def audit_target(target: str, timeout: int = 15, transports: Optional[Transports] = None,
                 include_discover: bool = False) -> Record:
    """Run ``tech``, ``dns`` and ``rdap`` (and ``discover``) for one target and merge them into one record.

    Never raises: an invalid or blocked target (checked before any request) and every failing
    engine end up in ``errors``, keyed ``target`` / ``tech`` / ``dns`` / ``rdap`` (/ ``discover``).
    ``status`` is ``ok`` (no errors), ``partial`` (some engines failed) or ``error``.

    With ``include_discover=False`` (the default) the record keys are exactly ``target``, ``url``,
    ``domain``, ``status``, ``tech``, ``dns``, ``rdap`` and ``errors``. ``include_discover=True``
    adds a ``discover`` section (robots.txt AI crawlers, llms.txt, security.txt, ...) before
    ``errors`` and computes ``status`` across all four engines.
    """
    transports = transports or {}
    names = PROFILE_ENGINES if include_discover else AUDIT_ENGINES
    errors: Dict[str, str] = {}
    record: Record = {'target': target, 'url': None, 'domain': None, 'status': 'error'}
    record.update({name: None for name in names})
    record['errors'] = errors
    try:
        url, domain = normalize_audit_target(target)
    except ValueError as exc:
        errors['target'] = f'invalid_target: {exc}'
        return record
    record.update(url=url, domain=domain)
    reason = blocked_url_reason(url)
    if reason:
        errors['target'] = f'blocked_target: {reason}'
        return record
    log.info('audit: %s (url=%s, domain=%s, discover=%s)', target, url, domain, include_discover)
    runners: Dict[str, Callable[[], EngineResult]] = {
        'tech': lambda: _audit_tech(url, timeout, transports.get('tech')),
        'dns': lambda: _audit_dns(domain, timeout, transports.get('dns')),
        'rdap': lambda: _audit_rdap(domain, timeout, transports.get('rdap')),
        'discover': lambda: _audit_discover(url, timeout, transports.get('discover')),
    }
    for name in names:
        try:
            section, error = runners[name]()
        except Exception as exc:  # one broken engine must never abort the batch
            log.warning('audit %s: %s engine failed: %s', target, name, exc)
            section, error = None, f'{type(exc).__name__}: {exc}'
        record[name] = section
        if error:
            errors[name] = error
    failed = sum(1 for name in names if name in errors)
    record['status'] = 'ok' if not failed else 'error' if failed == len(names) else 'partial'
    return record


def run_audit(targets: Sequence[str], timeout: int = 15, concurrency: int = 4,
              transports: Optional[Transports] = None, include_discover: bool = False) -> List[Record]:
    """Audit every target (``concurrency`` at a time); one record per target, in input order.

    ``include_discover=True`` adds the ``discover`` section (see :func:`audit_target`).
    """
    items = list(targets)
    if not items:
        return []
    workers = max(1, min(int(concurrency or 1), MAX_AUDIT_CONCURRENCY, len(items)))

    def work(target: str) -> Record:
        return audit_target(target, timeout=timeout, transports=transports, include_discover=include_discover)

    if workers == 1:
        return [work(target) for target in items]
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='web-intel-audit') as pool:
        return list(pool.map(work, items))


# --------------------------------------------------------------------------- dispatch


def _dispatch(args: argparse.Namespace, transports: Transports) -> List[Record]:
    if args.command == 'audit':
        return run_audit(args.targets, timeout=args.timeout, concurrency=args.concurrency,
                         transports=transports, include_discover=args.discover)
    transport = transports.get(args.command)
    if args.command == 'tech':
        return run_tech(args.targets, timeout=args.timeout, concurrency=args.concurrency, transport=transport)
    if args.command == 'rdap':
        return run_rdap(args.targets, timeout=args.timeout, transport=transport)
    if args.command == 'dns':
        return run_dns(args.targets, timeout=args.timeout, concurrency=args.concurrency, transport=transport)
    if args.command == 'discover':
        return run_discover(args.targets, timeout=args.timeout, concurrency=args.concurrency, transport=transport)
    if args.command == 'sitemap':
        return run_sitemap(args.targets, max_results=args.max_results, max_depth=args.max_depth,
                           timeout=args.timeout, transport=transport)
    if args.command == 'rss':
        return run_rss(args.targets, max_items=args.max_items, timeout=args.timeout, transport=transport)
    return run_meta(args.targets, timeout=args.timeout, concurrency=args.concurrency, transport=transport)


# --------------------------------------------------------------------------- targets


def parse_target_lines(text: str) -> List[str]:
    """One target per line; blank lines and lines starting with ``#`` are ignored."""
    targets: List[str] = []
    for line in text.lstrip('﻿').splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            targets.append(line)
    return targets


def read_targets_file(path: str) -> List[str]:
    """Read targets from ``path`` (``-`` reads ``sys.stdin``)."""
    try:
        if path == '-':
            text = sys.stdin.read()
        else:
            with open(os.path.expanduser(path), encoding='utf-8-sig') as handle:
                text = handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise CliError(f'cannot read targets file {path!r}: {exc}') from exc
    return parse_target_lines(text)


def resolve_targets(positional: Optional[Sequence[str]], targets_file: Optional[str] = None) -> List[str]:
    """Merge positional targets and ``--targets-file`` lines, de-duplicated in order.

    Raises :class:`CliError` when no target is left.
    """
    merged = [str(target).strip() for target in (positional or []) if str(target).strip()]
    if targets_file:
        merged.extend(read_targets_file(targets_file))
    targets = list(dict.fromkeys(merged))
    if not targets:
        raise CliError('no targets given: pass them as arguments or with --targets-file')
    return targets


# --------------------------------------------------------------------------- output


def _scalar(value: Any) -> Any:
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (int, float, str)):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(',', ':'))


def flatten_record(record: Mapping[str, Any], prefix: str = '') -> Dict[str, Any]:
    """Flatten one record for CSV.

    Nested objects become dotted columns (``events.registration``), lists of scalars are
    joined with ``"; "`` and lists containing objects are embedded as compact JSON.
    """
    flat: Dict[str, Any] = {}
    for key, value in record.items():
        name = f'{prefix}.{key}' if prefix else str(key)
        if isinstance(value, Mapping):
            if value:
                flat.update(flatten_record(value, name))
            else:
                flat[name] = ''
        elif isinstance(value, (list, tuple)):
            if all(not isinstance(item, (Mapping, list, tuple)) for item in value):
                flat[name] = '; '.join(str(_scalar(item)) for item in value)
            else:
                flat[name] = json.dumps(list(value), ensure_ascii=False, sort_keys=True, default=str,
                                        separators=(',', ':'))
        else:
            flat[name] = _scalar(value)
    return flat


def to_csv(records: Sequence[Any]) -> str:
    rows = [flatten_record(r) if isinstance(r, Mapping) else {'value': _scalar(r)} for r in records]
    columns: List[str] = []
    seen = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                columns.append(key)
    buffer = io.StringIO()
    if columns:
        writer = csv.DictWriter(buffer, fieldnames=columns, restval='', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    return buffer.getvalue()


def to_json(records: Sequence[Any]) -> str:
    return json.dumps(list(records), ensure_ascii=False, indent=2, default=str) + '\n'


def to_jsonl(records: Sequence[Any]) -> str:
    """JSON Lines: one compact object per line, ``\\n``-terminated (empty string for no records)."""
    return ''.join(json.dumps(record, ensure_ascii=False, separators=(',', ':'), default=str) + '\n'
                   for record in records)


def render_records(records: Sequence[Any], fmt: str) -> str:
    if fmt == 'csv':
        return to_csv(records)
    if fmt == 'jsonl':
        return to_jsonl(records)
    return to_json(records)


def write_output(text: str, out: Optional[str]) -> None:
    """Write to ``out`` (parent folders are created) or to stdout when ``out`` is empty or ``-``."""
    if out and out != '-':
        parent = os.path.dirname(os.path.abspath(os.path.expanduser(out)))
        os.makedirs(parent, exist_ok=True)
        with open(os.path.expanduser(out), 'w', encoding='utf-8', newline='') as handle:
            handle.write(text)
        return
    sys.stdout.write(text)
    sys.stdout.flush()


# --------------------------------------------------------------------------- argparse


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f'expected an integer, got {text!r}') from None
    if value < 1:
        raise argparse.ArgumentTypeError(f'must be >= 1, got {value}')
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='web-intel',
        description='Zero-dependency website intelligence: tech stack, RDAP/WHOIS, DNS (DoH), '
                    'sitemaps and feeds.',
        epilog='More tools: https://tuonili.github.io/b2b-intel/',
    )
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--timeout', type=_positive_int, default=15, metavar='SECS',
                        help='per-request timeout in seconds (default: 15)')
    common.add_argument('--format', choices=FORMATS, default='json',
                        help='output format: json array, jsonl (one object per line) or csv (default: json)')
    common.add_argument('--out', metavar='PATH', default=None,
                        help='write output to PATH instead of stdout')
    common.add_argument('--targets-file', metavar='PATH', default=None,
                        help="read more targets from PATH, one per line (blank lines and '#' comments "
                             "are ignored; '-' reads stdin)")
    common.add_argument('-v', '--verbose', action='store_true', help='log progress to stderr')

    sub = parser.add_subparsers(dest='command', metavar='COMMAND')
    sub.required = True

    audit = sub.add_parser('audit', parents=[common],
                           help='one-shot audit: tech stack + DNS/email + RDAP (+ AI readiness) per '
                                'domain or URL',
                           description='Run the tech, dns and rdap engines for every target and merge the '
                                       'results into one record per target (target, url, domain, status, '
                                       'tech, dns, rdap, errors). With --discover the discover engine '
                                       '(robots.txt AI crawlers, llms.txt, security.txt, ...) is added as '
                                       'a "discover" section. A bare domain is fetched as '
                                       'https://<domain>; explicit http(s) URLs are kept as given.')
    audit.add_argument('targets', nargs='*', metavar='TARGET', help='domains or http(s) URLs')
    audit.add_argument('--concurrency', type=_positive_int, default=4, metavar='N',
                       help='targets audited in parallel (default: 4, max 16)')
    audit.add_argument('--discover', action='store_true',
                       help='also run the discover engine (robots.txt AI crawlers, llms.txt, '
                            'security.txt, ads.txt, humans.txt) into a "discover" section: a unified '
                            'B2B + AI-readiness profile')

    discover = sub.add_parser('discover', parents=[common],
                              help='AI readiness: robots.txt AI crawlers, llms.txt, security.txt, ads.txt, '
                                   'humans.txt',
                              description='Probe the origin of every target for robots.txt (Sitemap: '
                                          'directives and the rules for AI crawlers such as GPTBot, '
                                          'ClaudeBot and CCBot), llms.txt, llms-full.txt, security.txt '
                                          '(RFC 9116), ads.txt and humans.txt. A bare domain is probed '
                                          'as https://<domain>; for URLs only scheme://host[:port] is '
                                          'used.')
    discover.add_argument('targets', nargs='*', metavar='TARGET', help='domains or http(s) URLs')
    discover.add_argument('--concurrency', type=_positive_int, default=4, metavar='N',
                          help='targets probed in parallel (default: 4, max 16)')

    tech = sub.add_parser('tech', parents=[common], help='detect technology stack & security headers',
                          description='Detect the technology stack, security headers, social links and '
                                      'contact emails of websites.')
    tech.add_argument('targets', nargs='*', metavar='URL')
    tech.add_argument('--concurrency', type=_positive_int, default=8, metavar='N',
                      help='parallel requests (default: 8, max 32)')

    rdap = sub.add_parser('rdap', parents=[common], help='RDAP/WHOIS lookups for domains, IPs and ASNs',
                          description='RDAP lookups. Queries may be domains, URLs, IPv4/IPv6 addresses, '
                                      'CIDR blocks or ASNs (AS15169).')
    rdap.add_argument('targets', nargs='*', metavar='QUERY')

    dns = sub.add_parser('dns', parents=[common],
                         help='DNS records, SPF/DMARC and email provider via DNS-over-HTTPS',
                         description='DNS-over-HTTPS lookups (A, AAAA, MX, TXT, NS, CNAME and the '
                                     '_dmarc TXT record) with SPF, DMARC and email-provider detection. '
                                     'Targets may be domains or URLs.')
    dns.add_argument('targets', nargs='*', metavar='DOMAIN')
    dns.add_argument('--concurrency', type=_positive_int, default=4, metavar='N',
                     help='domains looked up in parallel (default: 4, max 16)')

    sitemap = sub.add_parser('sitemap', parents=[common], help='extract URLs from robots.txt & sitemaps',
                             description='Extract URLs from robots.txt and XML sitemaps (indexes, gzip).')
    sitemap.add_argument('targets', nargs='*', metavar='URL')
    sitemap.add_argument('--max-results', type=_positive_int, default=500, metavar='N',
                         help='maximum URL records (default: 500)')
    sitemap.add_argument('--max-depth', type=_positive_int, default=3, metavar='N',
                         help='maximum sitemap-index nesting depth (default: 3, max 6)')

    rss = sub.add_parser('rss', parents=[common], help='scrape RSS / Atom / JSON feeds',
                         description='Scrape RSS, Atom and JSON feeds; HTML pages are searched for feeds.')
    rss.add_argument('targets', nargs='*', metavar='URL')
    rss.add_argument('--max-items', type=_positive_int, default=50, metavar='N',
                     help='maximum items per feed (default: 50)')

    meta = sub.add_parser(
        'meta', parents=[common], help='structured page metadata & B2B key-page extraction',
        description='Parse structured page metadata: title, description, canonical URL, language, charset, '
                    'robots meta, favicon, manifest, OpenGraph, Twitter Card, JSON-LD, headings, word count, '
                    'feeds, hreflang alternates, high-signal B2B/product key pages (pricing, docs, careers, '
                    'blog, changelog, status, contact, about, security, privacy, terms), social links and '
                    'contact emails.')
    meta.add_argument('targets', nargs='*', metavar='URL')
    meta.add_argument('--concurrency', type=_positive_int, default=8, metavar='N',
                      help='parallel requests (default: 8, max 32)')

    mcp_parser = sub.add_parser(
        'mcp', help='run a zero-dependency MCP (Model Context Protocol) stdio server',
        description='Run a Model Context Protocol server over stdio (JSON-RPC 2.0, newline-delimited '
                    'or Content-Length framed) for Claude Desktop, Cursor, Windsurf, Cline and other '
                    'MCP clients. Exposes the tools web_intel_audit, web_intel_discover, web_intel_tech, '
                    'web_intel_rdap, web_intel_dns, web_intel_sitemap, web_intel_rss, web_intel_meta and '
                    'web_intel_profile, the b2b-intel://catalog resource and the prompts '
                    'company_due_diligence, ai_readiness_audit and email_security_audit. Client config: '
                    '{"command": "web-intel", "args": ["mcp"]}.')
    mcp_parser.add_argument('-v', '--verbose', action='store_true',
                            help='log protocol activity to stderr (stdout carries only JSON-RPC)')
    return parser


def main(argv: Optional[Sequence[str]] = None, *, transports: Optional[Transports] = None) -> int:
    """Entry point of the ``web-intel`` console script; returns the process exit code.

    ``transports`` maps a subcommand name to a fake network transport (used by the tests);
    ``audit`` uses the ``tech``, ``dns`` and ``rdap`` entries (plus ``discover`` with ``--discover``).
    A command without any target (positional or ``--targets-file``) exits with code 2, like
    other usage errors.
    """
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format='%(levelname)s %(name)s: %(message)s')
    if args.command == 'mcp':
        from .mcp.server import run_mcp_server

        return run_mcp_server(verbose=args.verbose, transports=transports)
    try:
        args.targets = resolve_targets(args.targets, args.targets_file)
    except CliError as exc:
        sys.stderr.write(f'web-intel {args.command}: error: {exc}\n')
        raise SystemExit(EXIT_USAGE) from None
    try:
        records = _dispatch(args, transports or {})
    except (CliError, ValueError) as exc:
        sys.stderr.write(f'web-intel {args.command}: error: {exc}\n')
        return EXIT_USAGE
    text = render_records(records, args.format)
    try:
        write_output(text, args.out)
    except OSError as exc:
        sys.stderr.write(f'web-intel: cannot write output: {exc}\n')
        return EXIT_ERROR
    if args.out and args.out != '-':
        sys.stderr.write(f'Wrote {len(records)} record(s) to {args.out}\n')
    return EXIT_OK


def main_default_mcp(argv: Optional[Sequence[str]] = None, *, transports: Optional[Transports] = None) -> int:
    """Entry point of the ``web-intel-cli`` console script; returns the process exit code.

    Without arguments it starts the MCP stdio server (same as ``web-intel mcp``), which is how
    MCP registries and container launchers (Glama, toolsdk-mcp-registry, ``uvx web-intel-cli``)
    run a server by package name. Any other argument list is forwarded to :func:`main` unchanged,
    so ``web-intel-cli audit example.com`` or ``web-intel-cli --version`` behave like ``web-intel``.
    ``argv`` defaults to ``sys.argv[1:]``.
    """
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if len(argv) == 0:
        return main(['mcp'], transports=transports)
    return main(argv, transports=transports)


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
