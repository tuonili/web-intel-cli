"""Per-URL fetch + parse orchestration for the ``meta`` engine (pure stdlib, injectable transport).

SSRF protection and the retry/error behavior exactly match ``tech`` (see ``tech.detector.analyze_url``):
invalid URLs become ``errorCategory=invalid_url``; private/metadata URLs or redirects to private
hosts become ``errorCategory=blocked_url``; transient failures and 429/5xx responses are retried;
an HTTP status >= 400 becomes ``status=error`` with ``errorCategory=rate_limited`` (429) or
``http_error`` (everything else).
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..netguard import blocked_url_reason
from ..tech.detector import (DEFAULT_MAX_RETRIES, FetchError, Transport, dedupe_urls, fetch_with_retry,
                             normalize_headers, normalize_url)
from ..tech.http_client import decode_body, default_transport, error_message
from ..tech.records import strip_none
from .parser import parse_meta

MAX_CONCURRENCY = 32

__all__ = ['MAX_CONCURRENCY', 'fetch_meta', 'run_lookups', 'run_meta_scan']


def fetch_meta(raw_url: Any, transport: Optional[Transport] = None, *, timeout: float = 15.0,
              follow_redirects: bool = True, max_retries: int = DEFAULT_MAX_RETRIES,
              backoff_base: float = 1.0, sleep: Optional[Callable[[float], None]] = None) -> dict:
    """Fetch one URL and extract its structured metadata. Never raises: failures become ``status: error``."""
    started = time.monotonic()
    checked_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    input_url = raw_url if isinstance(raw_url, str) else str(raw_url)
    url = normalize_url(raw_url)
    base = {'url': url or input_url.strip(), 'inputUrl': input_url, 'checkedAt': checked_at}
    if not url:
        return strip_none({**base, 'status': 'error', 'errorCategory': 'invalid_url',
                           'errorMessage': f'Not a valid http(s) URL: {input_url!r}'[:500]})
    blocked = blocked_url_reason(url)
    if blocked:
        return strip_none({**base, 'status': 'error', 'errorCategory': 'blocked_url',
                           'errorMessage': f'{blocked}: {url}'[:500]})
    try:
        (status, final_url, raw_headers, body), attempts = fetch_with_retry(
            url, transport or default_transport, timeout, follow_redirects,
            max_retries=max_retries, backoff_base=backoff_base, sleep=sleep)
    except FetchError as err:
        return strip_none({**base, 'status': 'error', 'errorCategory': err.category,
                           'errorMessage': err.message, 'attempts': err.attempts,
                           'responseTimeMs': int((time.monotonic() - started) * 1000)})
    blocked = blocked_url_reason(final_url) if final_url != url else None
    if blocked:
        return strip_none({**base, 'finalUrl': final_url, 'status': 'error', 'errorCategory': 'blocked_url',
                           'attempts': attempts,
                           'errorMessage': f'Redirect blocked: {blocked}: {final_url}'[:500],
                           'responseTimeMs': int((time.monotonic() - started) * 1000)})
    record: Dict[str, Any] = {**base, 'finalUrl': final_url, 'status': 'ok', 'httpStatus': status,
                              'responseTimeMs': int((time.monotonic() - started) * 1000), 'attempts': attempts}
    try:
        headers, _cookies = normalize_headers(raw_headers)
        if isinstance(body, (bytes, bytearray)):
            body = decode_body(bytes(body), headers.get('content-type', ''), headers.get('content-encoding', ''))
        body = body if isinstance(body, str) else ''
        record.update(parse_meta(body, final_url))
    except Exception as exc:  # defensive: one odd page must never break the batch
        record.update(status='error', errorCategory='analysis_error', errorMessage=error_message(exc))
        return strip_none(record)
    if status >= 400:
        record.update(status='error', errorCategory='rate_limited' if status == 429 else 'http_error',
                      errorMessage=f'HTTP {status} after {attempts} attempt(s)')
    return strip_none(record)


def run_lookups(targets: Sequence[str], timeout: int = 15, concurrency: int = 8,
               transport: Optional[Transport] = None, sleep: Optional[Callable[[float], None]] = None
               ) -> List[dict]:
    """Fetch & parse every (deduped, order-preserved) target, ``concurrency`` at a time (max 32)."""
    urls = dedupe_urls(targets)
    if not urls:
        return []
    workers = max(1, min(int(concurrency or 1), MAX_CONCURRENCY, len(urls)))

    def work(url: str) -> dict:
        return fetch_meta(url, transport, timeout=float(timeout), sleep=sleep)

    if workers == 1:
        return [work(url) for url in urls]
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='web-intel-meta') as pool:
        return list(pool.map(work, urls))


def run_meta_scan(raw_input: Optional[dict], transport: Optional[Transport] = None,
                 sleep: Optional[Callable[[float], None]] = None) -> List[dict]:
    """Dict-input entry point: ``{"targets": [...], "timeout": 15, "concurrency": 8}``."""
    data = raw_input or {}
    targets = data.get('targets')
    if targets is None:
        targets = data.get('urls') or []
    if isinstance(targets, str):
        targets = [targets]
    timeout = int(data.get('timeout') or 15)
    concurrency = int(data.get('concurrency') or 8)
    return run_lookups(list(targets), timeout=timeout, concurrency=concurrency, transport=transport, sleep=sleep)
