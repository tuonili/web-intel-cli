"""Signature matching engine: headers, cookies, meta, script/link URLs and HTML body."""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Tuple

from .sig_catalog._base import (
    ANALYTICS, BACKEND, CATEGORY_ORDER, CDN, CMS, ECOMMERCE, FRONTEND, HOSTING, PAYMENT,
)
from .signatures import COMPILED_SIGNATURES, SIGNATURES_BY_NAME

MAX_HTML_MATCH_CHARS = 1_000_000
MAX_ASSETS = 800
MAX_EVIDENCE = 6
SNIPPET = 160
WEIGHTS = {'header': 0.9, 'cookie': 0.8, 'meta': 0.95, 'script': 0.85, 'html': 0.7}
IMPLIED_CONFIDENCE = 50
BUCKETS = {
    'cms': (CMS,),
    'frameworks': (FRONTEND, BACKEND),
    'ecommerce': (ECOMMERCE,),
    'analytics': (ANALYTICS,),
    'payments': (PAYMENT,),
    'cdn': (CDN,),
    'hosting': (HOSTING,),
}
_COOKIE_NAME = re.compile(r'(?:^|,)\s*([^=;,\s]+)=')


def _category_rank(category: str) -> int:
    return CATEGORY_ORDER.index(category) if category in CATEGORY_ORDER else 99


def cookie_names(set_cookie_values: Iterable[str]) -> List[str]:
    """Cookie names from ``Set-Cookie`` values (also handles comma-joined values)."""
    names: List[str] = []
    for value in set_cookie_values or ():
        for match in _COOKIE_NAME.finditer(str(value)):
            if match.group(1) not in names:
                names.append(match.group(1))
    return names


def normalize_headers(raw) -> Tuple[Dict[str, str], List[str]]:
    """Accept a dict, a list of pairs or an ``HTTPMessage``; return (lower-cased dict, cookie names)."""
    if raw is None:
        items: list = []
    elif hasattr(raw, 'items') and not isinstance(raw, (list, tuple)):
        items = list(raw.items())
    else:
        items = list(raw)
    headers: Dict[str, str] = {}
    set_cookies: List[str] = []
    for item in items:
        try:
            key, value = item
        except (TypeError, ValueError):
            continue
        name = str(key).strip().lower()
        for v in value if isinstance(value, (list, tuple)) else [value]:
            if v is None:
                continue
            v = str(v)
            if name == 'set-cookie':
                set_cookies.append(v)
            headers[name] = f'{headers[name]}, {v}' if name in headers else v
    return headers, cookie_names(set_cookies)


def _version(match) -> Optional[str]:
    if match is None or not match.re.groups or not match.group(1):
        return None
    version = match.group(1).strip(' .')
    return version if re.search(r'\d', version) else None


def _snippet(body: str, match) -> str:
    start = max(0, match.start() - 40)
    return re.sub(r'\s+', ' ', body[start:match.end() + 40]).strip()[:SNIPPET]


def _match_signature(sig: dict, headers: Dict[str, str], cookies: List[str],
                     meta: Dict[str, List[str]], assets: List[str], body: str):
    evidence: List[dict] = []
    versions: List[str] = []

    def hit(kind: str, match, **fields) -> None:
        item = {'type': kind, **fields}
        if item not in evidence:
            evidence.append(item)
        version = _version(match)
        if version:
            versions.append(version)

    for name, rx in sig.get('headers', {}).items():
        value = headers.get(name)
        match = rx.search(value) if value is not None else None
        if match:
            hit('header', match, name=name, value=value[:SNIPPET])
    for rx in sig.get('cookies', ()):
        cookie = next((c for c in cookies if rx.search(c)), None)
        if cookie:
            hit('cookie', None, name=cookie)
    for name, rx in sig.get('meta', {}).items():
        for value in meta.get(name, ()):
            match = rx.search(value)
            if match:
                hit('meta', match, name=name, value=value[:SNIPPET])
                break
    for rx in sig.get('scripts', ()):
        for src in assets:
            match = rx.search(src)
            if match:
                hit('script', match, value=src[:SNIPPET * 2])
                break
    for rx in sig.get('html', ()):
        match = rx.search(body)
        if match:
            hit('html', match, value=_snippet(body, match))
    return evidence, versions


def _confidence(evidence: List[dict]) -> int:
    miss = 1.0
    for item in evidence:
        miss *= 1.0 - WEIGHTS.get(item['type'], 0.5)
    return max(1, min(100, int(round((1.0 - miss) * 100))))


def _sort_key(tech: dict):
    rank = min((_category_rank(c) for c in tech['categories']), default=99)
    return rank, -tech['confidence'], tech['name'].lower()


def fingerprint(headers: Dict[str, str], cookies: Iterable[str], page: dict, html: str,
                include_evidence: bool = False, signatures: Optional[List[dict]] = None) -> List[dict]:
    """Match compiled signatures against one response; returns sorted technology dicts."""
    sigs = COMPILED_SIGNATURES if signatures is None else signatures
    page = page or {}
    meta = page.get('meta') or {}
    assets = list(page.get('scripts') or ())[:MAX_ASSETS]
    body = (html or '')[:MAX_HTML_MATCH_CHARS]
    headers = headers or {}
    cookie_list = list(cookies or ())
    found: Dict[str, dict] = {}
    implies: Dict[str, List[str]] = {}
    for sig in sigs:
        evidence, versions = _match_signature(sig, headers, cookie_list, meta, assets, body)
        if not evidence:
            continue
        tech = {'name': sig['name'], 'categories': list(sig['categories']),
                'confidence': _confidence(evidence), 'evidence': evidence[:MAX_EVIDENCE]}
        if versions:
            tech['version'] = versions[0]
        found[sig['name']] = tech
        implies[sig['name']] = list(sig.get('implies', ()))
    queue = list(found)
    while queue:
        parent = queue.pop(0)
        for child in implies.get(parent, ()):
            if child in found or child not in SIGNATURES_BY_NAME:
                continue
            child_sig = SIGNATURES_BY_NAME[child]
            found[child] = {'name': child, 'categories': list(child_sig['categories']),
                            'confidence': min(IMPLIED_CONFIDENCE, found[parent]['confidence']),
                            'evidence': [{'type': 'implied', 'by': parent}]}
            implies[child] = list(child_sig.get('implies', ()))
            queue.append(child)
    techs = sorted(found.values(), key=_sort_key)
    if not include_evidence:
        for tech in techs:
            tech.pop('evidence', None)
    return techs


def summarize(techs: List[dict]) -> dict:
    """Group technology names into summary buckets plus the ordered category list."""
    out: Dict[str, list] = {bucket: [] for bucket in BUCKETS}
    categories: List[str] = []
    for tech in techs:
        for category in tech['categories']:
            if category not in categories:
                categories.append(category)
        for bucket, bucket_categories in BUCKETS.items():
            if any(c in bucket_categories for c in tech['categories']) and tech['name'] not in out[bucket]:
                out[bucket].append(tech['name'])
    out['categories'] = sorted(categories, key=_category_rank)
    return out
