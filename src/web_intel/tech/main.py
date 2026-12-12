"""Orchestration: option parsing, URL collection and concurrent detection.

``run_detection`` takes an injectable transport, so it runs fully offline in tests.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable, List, Optional

from .detector import analyze_url, dedupe_urls
from .http_client import default_tls_probe, default_transport

def _int(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value) if value is not None and not isinstance(value, bool) else default
    except (TypeError, ValueError):
        number = default
    return max(low, min(high, number))


def _bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes', 'on')
    return bool(value)


def build_options(raw_input: Optional[dict]) -> dict:
    """Apply option defaults and min/max bounds."""
    data = raw_input or {}
    url_field = data.get('urlField')
    return {
        'urlField': url_field.strip() if isinstance(url_field, str) and url_field.strip() else 'url',
        'followRedirects': _bool(data.get('followRedirects'), True),
        'detectSecurityHeaders': _bool(data.get('detectSecurityHeaders'), True),
        'detectSocialAndContacts': _bool(data.get('detectSocialAndContacts'), True),
        'includeRawEvidence': _bool(data.get('includeRawEvidence'), False),
        'maxConcurrency': _int(data.get('maxConcurrency'), 8, 1, 32),
        'maxUrls': _int(data.get('maxUrls'), 100, 1, 5000),
        'requestTimeoutSecs': _int(data.get('requestTimeoutSecs'), 15, 3, 60),
    }


def _flatten(value: Any) -> List[str]:
    """Accept a list of strings, ``[{"url": ...}]`` request sources, or a newline/comma string."""
    if value is None:
        return []
    if isinstance(value, str):
        return [part for part in (p.strip() for p in value.replace(',', '\n').splitlines()) if part]
    out: List[str] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and isinstance(item.get('url'), str):
                out.append(item['url'])
    return out


def _get_path(item: dict, path: str) -> Any:
    if path in item:
        return item[path]
    current: Any = item
    for part in path.split('.'):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def collect_urls(raw_input: Optional[dict], dataset_items: Optional[Iterable] = None) -> List[str]:
    """URLs from ``urls`` then dataset items (``urlField``), deduped in order, capped at ``maxUrls``."""
    options = build_options(raw_input)
    raw = _flatten((raw_input or {}).get('urls'))
    for item in dataset_items or ():
        if isinstance(item, str):
            raw.append(item)
        elif isinstance(item, dict):
            raw.extend(_flatten(_get_path(item, options['urlField'])))
    return dedupe_urls(raw, options['maxUrls'])


def make_analyzer(options: dict, transport=None, tls_probe=None,
                  sleep: Optional[Callable[[float], None]] = None) -> Callable[[str], dict]:
    """Bind options to :func:`analyze_url`. TLS is probed only with the real network transport."""
    if tls_probe is None and transport is None:
        tls_probe = default_tls_probe
    use_transport = transport or default_transport

    def analyze(url: str) -> dict:
        return analyze_url(url, use_transport, timeout=options['requestTimeoutSecs'],
                           follow_redirects=options['followRedirects'],
                           detect_security=options['detectSecurityHeaders'],
                           detect_social=options['detectSocialAndContacts'],
                           include_evidence=options['includeRawEvidence'],
                           tls_probe=tls_probe, sleep=sleep)
    return analyze


def run_detection(raw_input: Optional[dict], dataset_items: Optional[Iterable] = None,
                  transport=None, *, tls_probe=None, sleep=None) -> List[dict]:
    """Analyze every collected URL concurrently; returns records in input order."""
    options = build_options(raw_input)
    urls = collect_urls(raw_input, dataset_items)
    if not urls:
        return []
    analyze = make_analyzer(options, transport, tls_probe, sleep)
    with ThreadPoolExecutor(max_workers=min(options['maxConcurrency'], len(urls))) as pool:
        return list(pool.map(analyze, urls))
