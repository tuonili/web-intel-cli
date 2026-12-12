"""Shared constants and helpers for the technology signature catalog."""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Union

FRONTEND = 'Frontend Framework'
JS_LIBRARY = 'JS Library'
CSS = 'CSS Framework'
CMS = 'CMS'
ECOMMERCE = 'Ecommerce'
ANALYTICS = 'Analytics'
TAG_MANAGER = 'Tag Manager'
PAYMENT = 'Payment'
CDN = 'CDN / Edge'
HOSTING = 'Hosting / PaaS'
WEB_SERVER = 'Web Server'
AUTH = 'Auth'
CRM = 'CRM / Marketing'
CHAT = 'Chat / Support'
CONSENT = 'Cookie Consent'
SECURITY = 'Security / WAF'
BUILD = 'Build / Bundler'
BACKEND = 'Backend Framework'

CATEGORY_ORDER = (
    CMS, ECOMMERCE, FRONTEND, BACKEND, CSS, JS_LIBRARY, BUILD, ANALYTICS,
    TAG_MANAGER, PAYMENT, CRM, CHAT, AUTH, CONSENT, CDN, HOSTING,
    WEB_SERVER, SECURITY,
)

RULE_KEYS = ('headers', 'cookies', 'meta', 'scripts', 'html')


def tech(
    name: str,
    categories: Union[str, Iterable[str]],
    *,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[List[str]] = None,
    meta: Optional[Dict[str, str]] = None,
    scripts: Optional[List[str]] = None,
    html: Optional[List[str]] = None,
    implies: Optional[List[str]] = None,
) -> dict:
    """Build one signature dict.

    ``headers`` / ``meta`` map a lower-case header or meta name to a regex
    ('' means the header/meta only has to be present). ``cookies`` match
    cookie names, ``scripts`` match ``<script src>`` / ``<link href>`` URLs and
    ``html`` match the raw body. When a pattern has a first capture group that
    matched, its value is reported as the technology version.
    """
    cats = [categories] if isinstance(categories, str) else list(categories)
    sig: dict = {'name': name, 'categories': cats}
    pairs = (('headers', headers), ('cookies', cookies), ('meta', meta),
             ('scripts', scripts), ('html', html), ('implies', implies))
    for key, value in pairs:
        if not value:
            continue
        if isinstance(value, dict):
            sig[key] = {k.lower(): v for k, v in value.items()}
        else:
            sig[key] = list(value)
    return sig
