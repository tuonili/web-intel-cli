"""Per-URL fetcher & analyzer with an injectable transport (pure stdlib).

``transport(url, timeout, follow_redirects) -> (status, final_url, headers, body)``
where ``headers`` is a dict or a list of ``(name, value)`` pairs and ``body`` is
text (bytes are decoded too).
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Callable, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .fingerprint import cookie_names, fingerprint, normalize_headers, summarize
from .http_client import classify_error, decode_body, default_transport, error_message
from .page_parser import extract_emails, extract_social_links, parse_page
from .records import sanitize_record, strip_none
from .security import audit_security_headers
from ..netguard import blocked_url_reason

Transport = Callable[[str, float, bool], Tuple[int, str, object, object]]
TlsProbe = Callable[[str, int, float], dict]

DEFAULT_MAX_RETRIES = 2
MAX_BACKOFF_SECS = 30.0
MAX_EMAILS = 20
_SCHEME = re.compile(r'^[a-zA-Z][a-zA-Z0-9+.-]*://')
_HOST = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$'
                   r'|^localhost$|^\d{1,3}(?:\.\d{1,3}){3}$')

__all__ = ['FetchError', 'analyze_url', 'cookie_names', 'dedupe_urls', 'fetch_with_retry',
           'fingerprint', 'is_retryable_status', 'normalize_headers', 'normalize_url',
           'strip_none', 'summarize']


class FetchError(Exception):
    def __init__(self, category: str, message: str, attempts: int) -> None:
        super().__init__(message)
        self.category = category
        self.message = message
        self.attempts = attempts


def normalize_url(raw) -> Optional[str]:
    """``stripe.com`` -> ``https://stripe.com``; returns None for non-http(s) or invalid input."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.startswith('//'):
        text = 'https:' + text
    elif not _SCHEME.match(text):
        text = 'https://' + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or '').lower().rstrip('.')
    if scheme not in ('http', 'https') or not host:
        return None
    try:
        host = host.encode('idna').decode('ascii')
    except UnicodeError:
        return None
    if not _HOST.match(host):
        return None
    default_port = {'http': 80, 'https': 443}[scheme]
    netloc = host if port in (None, default_port) else f'{host}:{port}'
    path = '' if parts.path in ('', '/') else parts.path
    return urlunsplit((scheme, netloc, path, parts.query, ''))


def dedupe_urls(raw_urls: Iterable, limit: Optional[int] = None) -> List[str]:
    """Normalize + dedupe preserving order; invalid entries are kept raw so they yield error records."""
    out: List[str] = []
    seen = set()
    for raw in raw_urls or ():
        if not isinstance(raw, str) or not raw.strip():
            continue
        url = normalize_url(raw) or raw.strip()
        key = url.rstrip('/')
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
        if limit is not None and len(out) >= limit:
            break
    return out


def is_retryable_status(status: int) -> bool:
    return status == 429 or 500 <= status <= 599


def _backoff(attempt: int, base: float, retry_after: Optional[str] = None) -> float:
    delay = base * (2 ** (attempt - 1))
    if retry_after:
        try:
            delay = max(delay, float(retry_after.strip()))
        except ValueError:
            pass
    return max(0.0, min(MAX_BACKOFF_SECS, delay))


def fetch_with_retry(url: str, transport: Transport, timeout: float, follow_redirects: bool,
                     max_retries: int = DEFAULT_MAX_RETRIES, backoff_base: float = 1.0,
                     sleep: Optional[Callable[[float], None]] = None):
    """Call ``transport`` retrying 429/5xx and transient errors with exponential backoff."""
    sleep = sleep or time.sleep
    attempts = 0
    while True:
        attempts += 1
        try:
            status, final_url, headers, body = transport(url, timeout, follow_redirects)
        except Exception as exc:
            category, transient = classify_error(exc)
            if transient and attempts <= max_retries:
                sleep(_backoff(attempts, backoff_base))
                continue
            raise FetchError(category, error_message(exc), attempts) from exc
        status = int(status or 0)
        if is_retryable_status(status) and attempts <= max_retries:
            lowered, _ = normalize_headers(headers)
            sleep(_backoff(attempts, backoff_base, lowered.get('retry-after')))
            continue
        return (status, final_url or url, headers, body), attempts


def _probe_tls(probe: TlsProbe, final_url: str, timeout: float) -> Optional[dict]:
    try:
        parts = urlsplit(final_url)
        if parts.scheme != 'https' or not parts.hostname:
            return None
        return probe(parts.hostname, parts.port or 443, min(float(timeout), 10.0))
    except Exception as exc:
        return {'error': error_message(exc)}


def analyze_url(raw_url, transport: Optional[Transport] = None, *, timeout: float = 15.0,
                follow_redirects: bool = True, detect_security: bool = True,
                detect_social: bool = True, include_evidence: bool = False,
                tls_probe: Optional[TlsProbe] = None, max_retries: int = DEFAULT_MAX_RETRIES,
                backoff_base: float = 1.0, sleep: Optional[Callable[[float], None]] = None) -> dict:
    """Fetch and analyze one URL. Never raises: failures become ``status: error`` records."""
    started = time.monotonic()
    checked_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    input_url = raw_url if isinstance(raw_url, str) else str(raw_url)
    url = normalize_url(raw_url)
    base = {'url': url or input_url.strip(), 'inputUrl': input_url, 'checkedAt': checked_at}
    if not url:
        return sanitize_record({**base, 'status': 'error', 'errorCategory': 'invalid_url',
                                'errorMessage': f'Not a valid http(s) URL: {input_url!r}'[:500]})
    blocked = blocked_url_reason(url)
    if blocked:
        return sanitize_record({**base, 'status': 'error', 'errorCategory': 'blocked_url',
                                'errorMessage': f'{blocked}: {url}'[:500]})
    try:
        (status, final_url, raw_headers, body), attempts = fetch_with_retry(
            url, transport or default_transport, timeout, follow_redirects,
            max_retries=max_retries, backoff_base=backoff_base, sleep=sleep)
    except FetchError as err:
        return sanitize_record({**base, 'status': 'error', 'errorCategory': err.category,
                                'errorMessage': err.message, 'attempts': err.attempts,
                                'responseTimeMs': int((time.monotonic() - started) * 1000)})
    blocked = blocked_url_reason(final_url) if final_url != url else None
    if blocked:
        return sanitize_record({**base, 'finalUrl': final_url, 'status': 'error',
                                'errorCategory': 'blocked_url', 'attempts': attempts,
                                'errorMessage': f'Redirect blocked: {blocked}: {final_url}'[:500],
                                'responseTimeMs': int((time.monotonic() - started) * 1000)})
    record = {**base, 'finalUrl': final_url, 'status': 'ok', 'httpStatus': status,
              'responseTimeMs': int((time.monotonic() - started) * 1000), 'attempts': attempts}
    try:
        headers, cookies = normalize_headers(raw_headers)
        if isinstance(body, (bytes, bytearray)):
            body = decode_body(bytes(body), headers.get('content-type', ''),
                               headers.get('content-encoding', ''))
        body = body if isinstance(body, str) else ''
        page = parse_page(body, final_url)
        techs = fingerprint(headers, cookies, page, body, include_evidence)
        record['technologies'] = techs
        record['technologiesCount'] = len(techs)
        record.update(summarize(techs))
        if detect_social:
            record.update(title=page['title'], description=page['description'],
                          canonicalUrl=page['canonicalUrl'],
                          socialLinks=extract_social_links(page['links']),
                          emails=extract_emails(body, page['mailtos'], MAX_EMAILS))
        if detect_security:
            audit = audit_security_headers(headers, final_url)
            record['securityHeaders'] = audit
            record['securityScore'] = audit['securityScore']
            record['securityGrade'] = audit['grade']
            if tls_probe is not None:
                record['tls'] = _probe_tls(tls_probe, final_url, timeout)
    except Exception as exc:  # defensive: one odd page must never break the batch
        record.update(status='error', errorCategory='analysis_error', errorMessage=error_message(exc))
        return sanitize_record(record)
    if status >= 400:
        record.update(status='error', errorCategory='rate_limited' if status == 429 else 'http_error',
                      errorMessage=f'HTTP {status} after {attempts} attempt(s)')
    return sanitize_record(record)
