"""OPML expansion and website feed auto-discovery."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

FEED_SUFFIXES = ("/feed", "/feed.xml", "/rss", "/rss.xml", "/atom.xml", "/feed.json", "/index.xml")

_FEED_MIME_TYPES = {
    "application/rss+xml",
    "application/atom+xml",
    "application/feed+json",
    "application/rdf+xml",
}


class OpmlParseError(ValueError):
    pass


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


_OPML_ATTR_RE = re.compile(r"<outline\b[^>]*?\bxmlurl\s*=\s*([\"'])(.*?)\1", re.I | re.S)


def extract_opml_urls(opml_xml: str | bytes | None) -> list[str]:
    """Return the (deduplicated, ordered) ``xmlUrl`` values from every OPML ``<outline>``."""
    if not opml_xml:
        return []
    if isinstance(opml_xml, bytes):
        opml_xml = opml_xml.decode("utf-8", errors="replace")
    text = opml_xml.lstrip("﻿").strip()
    urls: list[str] = []
    try:
        root = ET.fromstring(text)
        for el in root.iter():
            if _local(el.tag) != "outline":
                continue
            for key, value in el.attrib.items():
                if _local(key) == "xmlurl" and value and value.strip():
                    urls.append(value.strip())
    except ET.ParseError:
        # Fall back to a lenient regex for slightly broken OPML exports.
        import html as _html

        urls = [_html.unescape(m.group(2)).strip() for m in _OPML_ATTR_RE.finditer(text) if m.group(2).strip()]
        if not urls and "<outline" not in text.lower():
            raise OpmlParseError("Input is not valid OPML") from None
    seen: set[str] = set()
    out: list[str] = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            out.append(url)
    return out


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict[str, str]] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and attr.get("href") and self.base_href is None:
            self.base_href = attr["href"]
        elif tag == "link":
            self.links.append(attr)

    handle_startendtag = handle_starttag


def _is_feed_link(attr: dict[str, str]) -> bool:
    rels = {r.strip().lower() for r in attr.get("rel", "").split()}
    if "alternate" not in rels or not attr.get("href", "").strip():
        return False
    mime = attr.get("type", "").split(";")[0].strip().lower()
    title = attr.get("title", "").lower()
    href = attr.get("href", "").lower()
    if mime in _FEED_MIME_TYPES:
        return True
    if mime == "application/json":
        return any(w in title or w in href for w in ("feed", "rss", "atom"))
    if mime in ("text/xml", "application/xml"):
        return any(w in title or w in href for w in ("rss", "atom", "feed"))
    return False


def discover_feeds_from_html(html_text: str | None, base_url: str) -> list[str]:
    """Return absolute feed URLs declared via ``<link rel="alternate" type="...">`` in an HTML page."""
    if not html_text:
        return []
    collector = _LinkCollector()
    try:
        collector.feed(html_text)
        collector.close()
    except Exception:  # pragma: no cover - HTMLParser is lenient
        pass
    base = urljoin(base_url, collector.base_href) if collector.base_href else base_url
    out: list[str] = []
    for attr in collector.links:
        if not _is_feed_link(attr):
            continue
        url = urljoin(base, attr["href"].strip())
        if urlsplit(url).scheme in ("http", "https") and url not in out:
            out.append(url)
    return out


def candidate_feed_urls(base_url: str) -> list[str]:
    """Common feed path guesses for a website, relative to the site root and the current path."""
    parts = urlsplit(base_url)
    root = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    out: list[str] = []
    path = parts.path.rstrip("/")
    prefixes = [root + path] if path else []
    prefixes.append(root)
    for prefix in prefixes:
        for suffix in FEED_SUFFIXES:
            url = prefix + suffix
            if url not in out:
                out.append(url)
    return out


def looks_like_html(text: str, content_type: str = "") -> bool:
    ct = (content_type or "").lower()
    if "html" in ct and "xml" not in ct.replace("xhtml", ""):
        return True
    head = text.lstrip("﻿ \t\r\n")[:1024].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or ("<head" in head and "<rss" not in head)
