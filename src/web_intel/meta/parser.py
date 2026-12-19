"""HTML metadata parsing: OpenGraph, Twitter Card, JSON-LD, headings, feeds, hreflang and B2B key pages.

Pure ``html.parser.HTMLParser`` (stdlib only). ``parse_meta`` is the single entry point used by
``main.py``; everything else here is an implementation detail.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urljoin, urlsplit

from ..tech.page_parser import extract_emails, extract_social_links

MAX_PARSE_CHARS = 1_500_000
MAX_TITLE_CHARS = 300
MAX_DESCRIPTION_CHARS = 1000
MAX_HEADING_CHARS = 200
MAX_H1 = 10
MAX_H2 = 20
MAX_JSONLD_TYPES = 20
MAX_JSONLD_ITEMS = 10
MAX_FEEDS = 20
MAX_HREFLANG = 30
MAX_EMAILS = 20

_WS = re.compile(r'\s+')
_EXCLUDED_TEXT_TAGS = frozenset({'script', 'style', 'noscript', 'svg', 'template'})
_FEED_TYPES = frozenset({'application/rss+xml', 'application/atom+xml', 'application/feed+json'})

ATS_DOMAINS = ('greenhouse.io', 'lever.co', 'ashbyhq.com', 'workable.com', 'smartrecruiters.com', 'breezy.hr')
KEY_PAGE_KEYS = ('pricing', 'docs', 'careers', 'blog', 'changelog', 'status', 'contact', 'about', 'security',
                 'privacy', 'terms')
_KEY_PAGE_PATTERNS = {
    'pricing': re.compile(r'/(?:pricing|plans?)(?:/|$)', re.I),
    'docs': re.compile(r'/(?:docs?|documentation|developers?|api)(?:/|$)', re.I),
    'careers': re.compile(r'/(?:careers?|jobs|join-?us)(?:/|$)', re.I),
    'blog': re.compile(r'/(?:blog|news|insights)(?:/|$)', re.I),
    'changelog': re.compile(r'/(?:changelog|release-?notes|whats-?new)(?:/|$)', re.I),
    'status': re.compile(r'/(?:status)(?:/|$)', re.I),
    'contact': re.compile(r'/(?:contact(?:-us)?)(?:/|$)', re.I),
    'about': re.compile(r'/(?:about(?:-us)?|company|team)(?:/|$)', re.I),
    'security': re.compile(r'/(?:security|trust)(?:/|$)', re.I),
    'privacy': re.compile(r'/(?:privacy(?:-policy)?)(?:/|$)', re.I),
    'terms': re.compile(r'/(?:terms(?:-of-(?:service|use))?|tos)(?:/|$)', re.I),
}

__all__ = ['classify_key_pages', 'parse_meta']


def _clean_ws(text: str, limit: int) -> str:
    return _WS.sub(' ', text or '').strip()[:limit]


def _resolve(base_url: str, url: str) -> str:
    try:
        return urljoin(base_url, url) if base_url else url
    except ValueError:
        return url


class _MetaParser(HTMLParser):
    """Collect the raw tag signals ``parse_meta`` turns into the documented fields."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: Optional[str] = None
        self.title_parts: List[str] = []
        self._in_title = False
        self.metas: List[Dict[str, str]] = []
        self.links: List[Dict[str, str]] = []
        self.jsonld_blocks: List[str] = []
        self._in_jsonld = False
        self._jsonld_parts: List[str] = []
        self.headings: Dict[str, List[str]] = {'h1': [], 'h2': []}
        self._heading_tag: Optional[str] = None
        self._heading_parts: List[str] = []
        self.a_hrefs: List[str] = []
        self.mailtos: List[str] = []
        self._suppressed: Dict[str, int] = {}
        self._text_parts: List[str] = []

    def _is_suppressed(self) -> bool:
        return any(count > 0 for count in self._suppressed.values())

    def handle_starttag(self, tag: str, attrs: Sequence[Any]) -> None:
        a = {name: (value or '') for name, value in attrs}
        if tag in _EXCLUDED_TEXT_TAGS:
            self._suppressed[tag] = self._suppressed.get(tag, 0) + 1
        if tag == 'html':
            lang = a.get('lang', '').strip()
            if lang and self.html_lang is None:
                self.html_lang = lang
        elif tag == 'title':
            self._in_title = True
        elif tag == 'meta':
            self.metas.append(a)
        elif tag == 'link':
            self.links.append(a)
        elif tag == 'script' and (a.get('type') or '').strip().lower() == 'application/ld+json':
            self._in_jsonld = True
            self._jsonld_parts = []
        elif tag in ('h1', 'h2') and self._heading_tag is None:
            self._heading_tag = tag
            self._heading_parts = []
        elif tag == 'a':
            href = a.get('href', '').strip()
            if href:
                if href.lower().startswith('mailto:'):
                    self.mailtos.append(href)
                else:
                    self.a_hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag in _EXCLUDED_TEXT_TAGS and self._suppressed.get(tag):
            self._suppressed[tag] -= 1
        if tag == 'title' and self._in_title:
            self._in_title = False
        elif tag == 'script' and self._in_jsonld:
            self._in_jsonld = False
            text = ''.join(self._jsonld_parts).strip()
            if text:
                self.jsonld_blocks.append(text)
            self._jsonld_parts = []
        elif tag == self._heading_tag:
            text = _clean_ws(''.join(self._heading_parts), MAX_HEADING_CHARS)
            limit = MAX_H1 if self._heading_tag == 'h1' else MAX_H2
            bucket = self.headings[self._heading_tag]
            if text and len(bucket) < limit:
                bucket.append(text)
            self._heading_tag = None
            self._heading_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._in_jsonld:
            self._jsonld_parts.append(data)
        if self._heading_tag is not None:
            self._heading_parts.append(data)
        if not self._is_suppressed():
            self._text_parts.append(data)


def _first_meta_priority(metas: List[Dict[str, str]], keys: Sequence[str]) -> str:
    for key in keys:
        for m in metas:
            name = (m.get('name') or m.get('property') or m.get('http-equiv') or '').strip().lower()
            if name == key:
                content = (m.get('content') or '').strip()
                if content:
                    return content
    return ''


def _meta_group(metas: List[Dict[str, str]], prefix: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in metas:
        key = (m.get('property') or m.get('name') or '').strip().lower()
        if not key.startswith(prefix):
            continue
        sub = key[len(prefix):]
        content = (m.get('content') or '').strip()
        if sub and content and sub not in out:
            out[sub] = content
    return out


def _charset(metas: List[Dict[str, str]]) -> Optional[str]:
    for m in metas:
        charset = (m.get('charset') or '').strip()
        if charset:
            return charset.lower()
        if (m.get('http-equiv') or '').strip().lower() == 'content-type':
            match = re.search(r'charset=([\w-]+)', m.get('content') or '', re.I)
            if match:
                return match.group(1).strip().lower()
    return None


def _robots_meta(metas: List[Dict[str, str]]) -> Optional[str]:
    for m in metas:
        if (m.get('name') or '').strip().lower() == 'robots':
            content = (m.get('content') or '').strip()
            if content:
                return content
    return None


def _canonical(links: List[Dict[str, str]], base_url: str) -> Optional[str]:
    for link in links:
        if 'canonical' in (link.get('rel') or '').strip().lower().split():
            href = (link.get('href') or '').strip()
            if href:
                return _resolve(base_url, href)
    return None


def _first_link_by_rel_token(links: List[Dict[str, str]], base_url: str, tokens: Sequence[str]) -> Optional[str]:
    for link in links:
        rel_tokens = (link.get('rel') or '').strip().lower().split()
        if any(token in rel_tokens for token in tokens):
            href = (link.get('href') or '').strip()
            if href:
                return _resolve(base_url, href)
    return None


def _extract_feeds(links: List[Dict[str, str]], base_url: str) -> List[Dict[str, str]]:
    feeds: List[Dict[str, str]] = []
    seen = set()
    for link in links:
        if (link.get('rel') or '').strip().lower() != 'alternate':
            continue
        ltype = (link.get('type') or '').strip().lower()
        if ltype not in _FEED_TYPES:
            continue
        href = (link.get('href') or '').strip()
        if not href or len(feeds) >= MAX_FEEDS:
            continue
        absolute = _resolve(base_url, href)
        key = absolute.lower()
        if key in seen:
            continue
        seen.add(key)
        feed = {'url': absolute, 'type': ltype}
        title = (link.get('title') or '').strip()
        if title:
            feed['title'] = title
        feeds.append(feed)
    return feeds


def _extract_hreflang(links: List[Dict[str, str]], base_url: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen = set()
    for link in links:
        if (link.get('rel') or '').strip().lower() != 'alternate':
            continue
        hreflang = (link.get('hreflang') or '').strip()
        href = (link.get('href') or '').strip()
        if not hreflang or not href or len(out) >= MAX_HREFLANG:
            continue
        absolute = _resolve(base_url, href)
        key = (hreflang.lower(), absolute.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({'lang': hreflang, 'url': absolute})
    return out


def _parse_jsonld(blocks: List[str]) -> Dict[str, Any]:
    types: List[str] = []
    items: List[Dict[str, Any]] = []

    def add_type(value: Any) -> None:
        if isinstance(value, str) and value and value not in types and len(types) < MAX_JSONLD_TYPES:
            types.append(value)

    def add_item(node: Dict[str, Any]) -> None:
        if len(items) >= MAX_JSONLD_ITEMS:
            return
        item: Dict[str, Any] = {}
        raw_type = node.get('@type')
        if isinstance(raw_type, str) and raw_type:
            item['type'] = raw_type
        elif isinstance(raw_type, list):
            flat = [t for t in raw_type if isinstance(t, str) and t]
            if flat:
                item['type'] = flat[0] if len(flat) == 1 else flat
        for key in ('name', 'url', 'description'):
            value = node.get(key)
            if isinstance(value, str) and value.strip():
                item[key] = value.strip()
        same_as = node.get('sameAs')
        if isinstance(same_as, str) and same_as.strip():
            item['sameAs'] = [same_as.strip()]
        elif isinstance(same_as, list):
            urls = [s.strip() for s in same_as if isinstance(s, str) and s.strip()]
            if urls:
                item['sameAs'] = urls
        if item:
            items.append(item)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            raw_type = node.get('@type')
            if isinstance(raw_type, str):
                add_type(raw_type)
            elif isinstance(raw_type, list):
                for t in raw_type:
                    add_type(t)
            graph = node.get('@graph')
            if isinstance(graph, list):
                for sub in graph:
                    walk(sub)
            else:
                add_item(node)
        elif isinstance(node, list):
            for sub in node:
                walk(sub)

    for block in blocks:
        try:
            data = json.loads(block)
        except (ValueError, TypeError):
            continue
        try:
            walk(data)
        except Exception:  # noqa: BLE001 - one malformed JSON-LD block must never fail the page
            continue
    return {'types': types, 'items': items}


def _host_matches(link_host: str, base_host: str) -> bool:
    if not link_host or not base_host:
        return False
    bare_base = base_host[4:] if base_host.startswith('www.') else base_host
    bare_link = link_host[4:] if link_host.startswith('www.') else link_host
    return bare_link == bare_base or bare_link.endswith('.' + bare_base)


def classify_key_pages(hrefs: List[str], base_url: str) -> Dict[str, str]:
    """Classify ``<a href>`` links into the B2B/product key-page categories (first match wins)."""
    try:
        base_host = (urlsplit(base_url).hostname or '').lower() if base_url else ''
    except ValueError:
        base_host = ''
    found: Dict[str, str] = {}
    for raw in hrefs:
        if len(found) == len(KEY_PAGE_KEYS):
            break
        absolute = _resolve(base_url, raw)
        try:
            parts = urlsplit(absolute)
        except ValueError:
            continue
        if parts.scheme not in ('http', 'https'):
            continue
        host = (parts.hostname or '').lower()
        path = parts.path.lower()
        is_ats = any(host == domain or host.endswith('.' + domain) for domain in ATS_DOMAINS)
        same_site = _host_matches(host, base_host)
        if not same_site and not is_ats:
            continue
        if 'careers' not in found and is_ats:
            found['careers'] = absolute
        if not same_site:
            continue
        if 'status' not in found and host.startswith('status.'):
            found['status'] = absolute
        for key in KEY_PAGE_KEYS:
            if key in found:
                continue
            pattern = _KEY_PAGE_PATTERNS.get(key)
            if pattern and pattern.search(path):
                found[key] = absolute
    return found


def parse_meta(html: str, base_url: str = '') -> Dict[str, Any]:
    """Parse one HTML page into the ``meta`` engine's structured signals."""
    parser = _MetaParser()
    try:
        parser.feed((html or '')[:MAX_PARSE_CHARS])
        parser.close()
    except Exception:  # extremely malformed markup: keep what was parsed
        pass

    title = _clean_ws(''.join(parser.title_parts), MAX_TITLE_CHARS) or None
    description = _clean_ws(
        _first_meta_priority(parser.metas, ('description', 'og:description', 'twitter:description')),
        MAX_DESCRIPTION_CHARS) or None
    open_graph = _meta_group(parser.metas, 'og:') or None
    twitter_card = _meta_group(parser.metas, 'twitter:') or None
    json_ld = _parse_jsonld(parser.jsonld_blocks)
    if not json_ld['types'] and not json_ld['items']:
        json_ld = None
    absolute_links = [_resolve(base_url, href) for href in parser.a_hrefs]
    return {
        'title': title,
        'description': description,
        'canonicalUrl': _canonical(parser.links, base_url),
        'lang': parser.html_lang or None,
        'charset': _charset(parser.metas),
        'robotsMeta': _robots_meta(parser.metas),
        'favicon': _first_link_by_rel_token(parser.links, base_url, ('icon', 'apple-touch-icon')),
        'manifestUrl': _first_link_by_rel_token(parser.links, base_url, ('manifest',)),
        'openGraph': open_graph,
        'twitterCard': twitter_card,
        'jsonLd': json_ld,
        'headings': parser.headings,
        'wordCount': len(''.join(parser._text_parts).split()),
        'feeds': _extract_feeds(parser.links, base_url),
        'hreflang': _extract_hreflang(parser.links, base_url),
        'keyPages': classify_key_pages(parser.a_hrefs, base_url),
        'socialLinks': extract_social_links(absolute_links),
        'emails': extract_emails(html or '', parser.mailtos, MAX_EMAILS),
    }
