"""DNS intelligence over DNS-over-HTTPS: records, SPF, DMARC and email-provider detection.

For every target (a domain or a URL) the ``A``, ``AAAA``, ``MX``, ``TXT``, ``NS`` and
``CNAME`` records plus the DMARC TXT record at ``_dmarc.<domain>`` are fetched through
:mod:`web_intel.dns.client`. IP literals and private / local hostnames are rejected as
error records before any request is made.
"""
from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from ..netguard import blocked_host_reason, parse_ip, private_network_allowed
from .client import DEFAULT_ENDPOINTS, DohError, Transport, query_doh

Record = Dict[str, Any]

log = logging.getLogger(__name__)

RECORD_TYPES: Tuple[str, ...] = ('A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME')
TYPE_CODES = {'A': 1, 'NS': 2, 'CNAME': 5, 'MX': 15, 'TXT': 16, 'AAAA': 28}
RCODES = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}
DMARC_PREFIX = '_dmarc.'
MAX_CONCURRENCY = 16

# (host pattern, provider): matched on label boundaries against the MX hosts first (in
# priority order), then against the SPF include:/redirect= hosts.
EMAIL_PROVIDERS: Tuple[Tuple[str, str], ...] = (
    ('aspmx.l.google.com', 'Google Workspace'),
    ('googlemail.com', 'Google Workspace'),
    ('smtp.google.com', 'Google Workspace'),
    ('_spf.google.com', 'Google Workspace'),
    ('mail.protection.outlook.com', 'Microsoft 365'),
    ('spf.protection.outlook.com', 'Microsoft 365'),
    ('mx.cloudflare.net', 'Cloudflare Email Routing'),
    ('mail.protonmail.ch', 'Proton Mail'),
    ('_spf.protonmail.ch', 'Proton Mail'),
    ('mx.zoho.', 'Zoho Mail'),
    ('messagingengine.com', 'Fastmail'),
    ('mimecast.com', 'Mimecast'),
    ('pphosted.com', 'Proofpoint'),
)

_LABEL_RE = re.compile(r'^(?!-)[a-z0-9_-]{1,63}(?<!-)$')
_TXT_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_SPF_RE = re.compile(r'^v=spf1(?:\s|$)', re.IGNORECASE)
_DMARC_RE = re.compile(r'^v=dmarc1\s*(?:;|$)', re.IGNORECASE)


# --------------------------------------------------------------------------- input


def normalize_domain(text: Any) -> str:
    """Turn a domain or URL into a lower-case ASCII hostname.

    ``https://Sub.Example.com:8443/path`` -> ``sub.example.com``; the port, path and a
    trailing dot are removed and IDNs are punycoded. IP literals are returned as-is (the
    caller rejects them). Raises ``ValueError`` for anything that is not a hostname.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError('empty query')
    value = text.strip()
    if '://' not in value and parse_ip(value) is not None:
        return value.strip('[]').lower()
    try:
        host = urlsplit(value if '://' in value else '//' + value).hostname
    except ValueError as exc:
        raise ValueError(f'malformed URL: {text!r}') from exc
    host = (host or '').strip().rstrip('.')
    if not host:
        raise ValueError(f'no domain in {text!r}')
    if parse_ip(host) is not None:
        return host.lower()
    if not host.isascii():
        try:
            host = host.encode('idna').decode('ascii')
        except UnicodeError as exc:
            raise ValueError(f'not a valid domain: {text!r}') from exc
    host = host.lower()
    if len(host) > 253 or not all(_LABEL_RE.match(label) for label in host.split('.')):
        raise ValueError(f'not a valid domain: {text!r}')
    return host


def check_domain(domain: str) -> Optional[str]:
    """Return why ``domain`` must not be looked up, or ``None`` when it is acceptable."""
    if not private_network_allowed():
        reason = blocked_host_reason(domain)
        if reason:
            return reason
    if parse_ip(domain) is not None:
        return 'IP literals are not allowed, expected a domain name'
    return None


# --------------------------------------------------------------------------- parsing


def _unique(values: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _host(value: str) -> str:
    return value.strip().rstrip('.').lower()


def _answers(response: Any, rtype: str) -> List[str]:
    """``data`` strings of the answers of type ``rtype`` (CNAME hops in A answers are skipped)."""
    if not isinstance(response, Mapping):
        return []
    code = TYPE_CODES[rtype]
    values: List[str] = []
    for answer in response.get('Answer') or []:
        if not isinstance(answer, Mapping):
            continue
        try:
            if int(answer.get('type')) != code:
                continue
        except (TypeError, ValueError):
            continue
        data = answer.get('data')
        if isinstance(data, str) and data.strip():
            values.append(data.strip())
    return _unique(values)


def parse_txt(data: Any) -> str:
    """Join the quoted character-strings of a TXT answer and resolve ``\\"`` / ``\\DDD`` escapes."""
    text = str(data).strip()
    raw = text
    if text.startswith('"'):
        chunks = _TXT_CHUNK_RE.findall(text)
        if chunks:
            raw = ''.join(chunks)
    if '\\' not in raw:
        return raw
    out = bytearray()
    index = 0
    while index < len(raw):
        char = raw[index]
        if char == '\\' and index + 1 < len(raw):
            digits = raw[index + 1:index + 4]
            if len(digits) == 3 and digits.isdigit() and int(digits) < 256:
                out.append(int(digits))
                index += 4
                continue
            out.extend(raw[index + 1].encode('utf-8'))
            index += 2
            continue
        out.extend(char.encode('utf-8'))
        index += 1
    return out.decode('utf-8', errors='replace')


def parse_mx(values: Iterable[str]) -> List[Dict[str, Any]]:
    """``["10 alt1.aspmx.l.google.com."]`` -> ``[{"priority": 10, "host": ...}]`` sorted by priority."""
    entries: List[Dict[str, Any]] = []
    seen = set()
    for value in values:
        parts = value.split()
        if len(parts) != 2:
            continue
        try:
            priority = int(parts[0])
        except ValueError:
            continue
        host = _host(parts[1])
        if not host or (priority, host) in seen:  # "0 ." is a null MX (RFC 7505)
            continue
        seen.add((priority, host))
        entries.append({'priority': priority, 'host': host})
    return sorted(entries, key=lambda entry: (entry['priority'], entry['host']))


def extract_spf(txt: Iterable[str]) -> Optional[str]:
    """The first ``v=spf1 ...`` TXT record, or ``None``."""
    return next((value.strip() for value in txt if _SPF_RE.match(value.strip())), None)


def extract_dmarc(txt: Iterable[str]) -> Optional[str]:
    """The first ``v=DMARC1 ...`` TXT record, or ``None``."""
    return next((value.strip() for value in txt if _DMARC_RE.match(value.strip())), None)


def spf_hosts(spf: Optional[str]) -> List[str]:
    """Hosts referenced by ``include:`` and ``redirect=`` in an SPF record."""
    hosts: List[str] = []
    for term in (spf or '').split()[1:]:
        term = term.lstrip('+-~?').lower()
        for prefix in ('include:', 'redirect='):
            if term.startswith(prefix):
                hosts.append(_host(term[len(prefix):].split('/', 1)[0]))
    return _unique(hosts)


def _matches(host: str, pattern: str) -> bool:
    return ('.' + pattern.strip('.').lower() + '.') in ('.' + _host(host) + '.')


def detect_email_provider(mx_hosts: Sequence[str], spf: Optional[str] = None) -> Optional[str]:
    """Infer the mailbox provider from MX hosts (first) and SPF include hosts."""
    for host in list(mx_hosts) + spf_hosts(spf):
        for pattern, provider in EMAIL_PROVIDERS:
            if _matches(host, pattern):
                return provider
    return None


def _rcode(response: Any) -> Optional[str]:
    try:
        code = int(response.get('Status'))
    except (AttributeError, TypeError, ValueError):
        return None
    return RCODES.get(code, str(code))


# --------------------------------------------------------------------------- lookups


def error_record(query: Any, domain: Optional[str], error: str) -> Record:
    return {'query': query, 'domain': domain, 'found': False, 'error': error}


def lookup_domain(domain: str, query: Any = None, transport: Optional[Transport] = None,
                  timeout: float = 15.0, endpoints: Sequence[str] = DEFAULT_ENDPOINTS) -> Record:
    """Query every record type for one (already validated) domain and build its record."""
    query = domain if query is None else query
    responses: Dict[str, Mapping[str, Any]] = {}
    failures: Dict[str, str] = {}

    def ask(name: str, rtype: str, key: str) -> None:
        try:
            responses[key] = query_doh(name, rtype, transport=transport, timeout=timeout, endpoints=endpoints)
        except DohError as exc:
            failures[key] = exc.reason

    for rtype in RECORD_TYPES:
        ask(domain, rtype, rtype)
    ask(DMARC_PREFIX + domain, 'TXT', 'DMARC')

    answered = [rtype for rtype in RECORD_TYPES if rtype in responses]
    if not answered:
        return error_record(query, domain, f"doh_failed: {failures.get('A', 'no response')}")

    a = _answers(responses.get('A'), 'A')
    aaaa = _answers(responses.get('AAAA'), 'AAAA')
    cname = _unique(_host(value) for value in _answers(responses.get('CNAME'), 'CNAME'))
    ns = _unique(_host(value) for value in _answers(responses.get('NS'), 'NS'))
    mx = parse_mx(_answers(responses.get('MX'), 'MX'))
    txt = _unique(parse_txt(value) for value in _answers(responses.get('TXT'), 'TXT'))
    spf = extract_spf(txt)
    dmarc = extract_dmarc(parse_txt(value) for value in _answers(responses.get('DMARC'), 'TXT'))

    record: Record = {
        'domain': domain,
        'query': query,
        'found': bool(a or aaaa or cname or ns or mx or txt),
        'status': _rcode(responses[answered[0]]),
        'a': a,
        'aaaa': aaaa,
        'cname': cname,
        'ns': ns,
        'mx': mx,
        'txt': txt,
        'spf': spf,
        'dmarc': dmarc,
        'emailProvider': detect_email_provider([entry['host'] for entry in mx], spf),
        'hasSpf': spf is not None,
        'hasDmarc': dmarc is not None,
    }
    if failures:
        record['errors'] = failures
    return record


def run_lookups(queries: Sequence[Any], transport: Optional[Transport] = None, timeout: float = 15.0,
                concurrency: int = 4, endpoints: Sequence[str] = DEFAULT_ENDPOINTS) -> List[Record]:
    """One record per distinct domain (input order); invalid / blocked targets become error records."""
    slots: List[Optional[Record]] = []
    jobs: List[Tuple[int, Any, str]] = []
    seen = set()
    for query in queries:
        try:
            domain = normalize_domain(query)
        except ValueError as exc:
            slots.append(error_record(query, None, f'invalid_query: {exc}'))
            continue
        reason = check_domain(domain)
        if reason:
            slots.append(error_record(query, domain, f'blocked_domain: {reason}'))
            continue
        if domain in seen:
            continue
        seen.add(domain)
        jobs.append((len(slots), query, domain))
        slots.append(None)

    def work(job: Tuple[int, Any, str]) -> Record:
        _index, query, domain = job
        log.info('DoH lookup: %s', domain)
        return lookup_domain(domain, query=query, transport=transport, timeout=timeout, endpoints=endpoints)

    workers = max(1, min(int(concurrency or 1), MAX_CONCURRENCY, len(jobs) or 1))
    if workers == 1:
        results = [work(job) for job in jobs]
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='web-intel-dns') as pool:
            results = list(pool.map(work, jobs))
    for (index, _query, _domain), record in zip(jobs, results):
        slots[index] = record
    return [record for record in slots if record is not None]
