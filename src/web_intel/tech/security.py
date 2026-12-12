"""HTTP security header audit with a transparent 0-100 score.

Weights: HSTS 25, CSP 25, X-Frame-Options (or CSP frame-ancestors) 15,
X-Content-Type-Options 15, Referrer-Policy 10, Permissions-Policy 10.
"""
from __future__ import annotations

import re
from typing import Dict, Optional

MAX_VALUE = 400
HSTS_STRONG_MAX_AGE = 15_552_000  # 180 days
STRONG_REFERRER = {'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'}


def _entry(value: Optional[str], score: int, max_score: int) -> dict:
    entry = {'present': value is not None, 'score': score, 'maxScore': max_score}
    if value is not None:
        entry['value'] = value[:MAX_VALUE]
    return entry


def grade(score: int) -> str:
    for threshold, letter in ((90, 'A'), (75, 'B'), (60, 'C'), (40, 'D')):
        if score >= threshold:
            return letter
    return 'F'


def _hsts(value: Optional[str], is_https: bool) -> dict:
    if value is None:
        return _entry(None, 0, 25)
    match = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    max_age = int(match.group(1)) if match else 0
    score = 0
    if is_https:
        score = 25 if max_age >= HSTS_STRONG_MAX_AGE else (15 if max_age > 0 else 0)
    entry = _entry(value, score, 25)
    low = value.lower()
    entry.update(maxAge=max_age, includeSubDomains='includesubdomains' in low, preload='preload' in low)
    return entry


def _csp(value: Optional[str], report_only: Optional[str]) -> dict:
    if value:
        unsafe = bool(re.search(r"'unsafe-(?:inline|eval)'", value, re.I))
        entry = _entry(value, 20 if unsafe else 25, 25)
        entry['unsafeDirectives'] = unsafe
        return entry
    if report_only:
        entry = _entry(report_only, 5, 25)
        entry['reportOnly'] = True
        return entry
    return _entry(None, 0, 25)


def audit_security_headers(headers: Dict[str, str], final_url: str = '') -> dict:
    """Audit lower-cased response ``headers``; returns per-header details and the score."""
    get = headers.get
    is_https = (final_url or '').lower().startswith('https://')
    csp_value = get('content-security-policy')

    xfo_value = get('x-frame-options')
    frame_ancestors = bool(csp_value and 'frame-ancestors' in csp_value.lower())
    strong_xfo = bool(xfo_value and xfo_value.strip().upper() in ('DENY', 'SAMEORIGIN'))
    xfo = _entry(xfo_value, 15 if strong_xfo or frame_ancestors else (5 if xfo_value else 0), 15)
    if frame_ancestors:
        xfo['viaCspFrameAncestors'] = True

    xcto_value = get('x-content-type-options')
    xcto = _entry(xcto_value, 15 if xcto_value and xcto_value.strip().lower() == 'nosniff' else 0, 15)

    ref_value = get('referrer-policy')
    tokens = [t.strip().lower() for t in (ref_value or '').split(',') if t.strip()]
    ref_score = 10 if tokens and tokens[-1] in STRONG_REFERRER else (5 if ref_value else 0)
    referrer = _entry(ref_value, ref_score, 10)

    perm_value, feature_value = get('permissions-policy'), get('feature-policy')
    permissions = _entry(perm_value if perm_value is not None else feature_value,
                         10 if perm_value is not None else (5 if feature_value is not None else 0), 10)

    result = {
        'https': is_https,
        'hsts': _hsts(get('strict-transport-security'), is_https),
        'csp': _csp(csp_value, get('content-security-policy-report-only')),
        'xFrameOptions': xfo,
        'xContentTypeOptions': xcto,
        'referrerPolicy': referrer,
        'permissionsPolicy': permissions,
    }
    keys = ('hsts', 'csp', 'xFrameOptions', 'xContentTypeOptions', 'referrerPolicy', 'permissionsPolicy')
    score = sum(result[k]['score'] for k in keys)
    result['securityScore'] = max(0, min(100, score))
    result['grade'] = grade(result['securityScore'])
    result['missing'] = [k for k in keys if not result[k]['present']]
    leaks = []
    server = get('server')
    if server and re.search(r'\d', server):
        leaks.append(f'server: {server}'[:200])
    for name in ('x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'):
        if get(name):
            leaks.append(f'{name}: {get(name)}'[:200])
    result['infoLeaks'] = leaks
    return result
