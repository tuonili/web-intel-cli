"""Unified parser for RSS 2.0, RSS 1.0/RDF, Atom 1.0 and JSON Feed 1.0/1.1."""

from __future__ import annotations

import html
import json
import re
import xml.etree.ElementTree as ET
from html.entities import name2codepoint
from typing import Any
from urllib.parse import urljoin, urlsplit

from .utils import html_to_text, parse_datetime, strip_none, truncate

ATOM = "http://www.w3.org/2005/Atom"
RSS1 = "http://purl.org/rss/1.0/"
RSS09 = "http://my.netscape.com/rdf/simple/0.9/"
RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
CONTENT = "http://purl.org/rss/1.0/modules/content/"
DC = "http://purl.org/dc/elements/1.1/"
MEDIA = "http://search.yahoo.com/mrss/"
ITUNES = "http://www.itunes.com/dtds/podcast-1.0.dtd"
XML_BASE = "{http://www.w3.org/XML/1998/namespace}base"

SUMMARY_MAX_CHARS = 500


class FeedParseError(Exception):
    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.message = message

    def __str__(self) -> str:
        return f"[{self.category}] {self.message}"


def _q(ns: str, name: str) -> str:
    return f"{{{ns}}}{name}" if ns else name


def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


# ---------------------------------------------------------------------------
# XML helpers
# ---------------------------------------------------------------------------

_DOCTYPE_RE = re.compile(r"<!DOCTYPE[^>\[]*(?:\[.*?\])?\s*>", re.I | re.S)
_NAMED_ENTITY_RE = re.compile(r"&([A-Za-z][A-Za-z0-9]*);")
_BARE_AMP_RE = re.compile(r"&(?!(?:[A-Za-z][A-Za-z0-9]*|#[0-9]+|#[xX][0-9A-Fa-f]+);)")
_INVALID_XML_CHARS_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f]")
_XML_PREDEFINED = {"amp", "lt", "gt", "quot", "apos"}


def _repair_xml(text: str) -> str:
    """Best-effort repair of common feed breakage (HTML entities, bare ampersands, control chars)."""

    def _entity(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in _XML_PREDEFINED:
            return match.group(0)
        cp = name2codepoint.get(name)
        return f"&#{cp};" if cp else f"&amp;{name};"

    text = _INVALID_XML_CHARS_RE.sub("", text)
    text = _NAMED_ENTITY_RE.sub(_entity, text)
    return _BARE_AMP_RE.sub("&amp;", text)


def _parse_xml(text: str) -> ET.Element:
    # DTDs are never needed for feeds; removing them prevents entity-expansion attacks.
    text = _DOCTYPE_RE.sub("", text, count=1)
    try:
        return ET.fromstring(text)
    except ET.ParseError as first_exc:
        try:
            return ET.fromstring(_repair_xml(text))
        except ET.ParseError:
            raise FeedParseError("invalid_feed", f"Malformed XML: {first_exc}") from None


_NS_DECL_RE = re.compile(r'\s+xmlns(?::[\w.-]+)?="[^"]*"')
_NS_PREFIX_RE = re.compile(r"<(/?)(?:ns\d+|html|xhtml):")


def _inner_xml(el: ET.Element) -> str:
    parts = [html.escape(el.text, quote=False) if el.text else ""]
    for child in el:
        parts.append(ET.tostring(child, encoding="unicode"))
    out = "".join(parts)
    out = _NS_DECL_RE.sub("", out)
    return _NS_PREFIX_RE.sub(r"<\1", out)


def _raw(el: ET.Element | None) -> str:
    """Raw text of an element: its text (CDATA/escaped HTML) or serialized child markup."""
    if el is None:
        return ""
    if len(el):
        return _inner_xml(el).strip()
    return (el.text or "").strip()


def _findtext(el: ET.Element, *tags: str) -> str:
    for tag in tags:
        for child in el.findall(tag):
            value = _raw(child)
            if value:
                return value
    return ""


def _abs(url: str | None, base: str) -> str | None:
    if not url:
        return None
    url = url.strip()
    if not url:
        return None
    if url.startswith("//"):
        return (urlsplit(base).scheme or "https") + ":" + url
    joined = urljoin(base, url) if base else url
    return joined


def _to_int(value: Any) -> int | None:
    try:
        num = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return num if num >= 0 else None


_IMG_RE = re.compile(r"<img\b[^>]*?\bsrc\s*=\s*([\"'])(.*?)\1", re.I | re.S)


def _first_img(raw_html: str | None, base: str) -> str | None:
    if not raw_html:
        return None
    match = _IMG_RE.search(raw_html)
    if not match:
        return None
    src = html.unescape(match.group(2)).strip()
    if not src or src.startswith("data:"):
        return None
    return _abs(src, base)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        value = (value or "").strip()
        if value and value.lower() not in seen:
            seen.add(value.lower())
            out.append(value)
    return out


# ---------------------------------------------------------------------------
# Media helpers (RSS & Atom)
# ---------------------------------------------------------------------------


def _media_contents(el: ET.Element) -> list[ET.Element]:
    found = list(el.findall(_q(MEDIA, "content")))
    for group in el.findall(_q(MEDIA, "group")):
        found.extend(group.findall(_q(MEDIA, "content")))
    return found


def _is_image(mime: str, medium: str = "") -> bool:
    return medium.lower() == "image" or mime.lower().startswith("image/")


def _media_image(el: ET.Element, base: str) -> str | None:
    for thumb in list(el.findall(_q(MEDIA, "thumbnail"))) + [
        t for g in el.findall(_q(MEDIA, "group")) for t in g.findall(_q(MEDIA, "thumbnail"))
    ]:
        if thumb.get("url"):
            return _abs(thumb.get("url"), base)
    for media in _media_contents(el):
        if media.get("url") and _is_image(media.get("type", ""), media.get("medium", "")):
            return _abs(media.get("url"), base)
    itunes_image = el.find(_q(ITUNES, "image"))
    if itunes_image is not None and (itunes_image.get("href") or (itunes_image.text or "").strip()):
        return _abs(itunes_image.get("href") or itunes_image.text, base)
    for enc in el.findall("enclosure"):
        if enc.get("url") and _is_image(enc.get("type", "")):
            return _abs(enc.get("url"), base)
    return None


def _enclosure(url: str | None, mime: str | None, length: Any, base: str, title: str | None = None) -> dict | None:
    absolute = _abs(url, base)
    if not absolute:
        return None
    return strip_none(
        {"url": absolute, "type": (mime or "").strip() or None, "length": _to_int(length), "title": title}
    )


def _rss_enclosures(el: ET.Element, base: str) -> list[dict]:
    out: list[dict] = []
    for enc in el.findall("enclosure"):
        item = _enclosure(enc.get("url"), enc.get("type"), enc.get("length"), base)
        if item:
            out.append(item)
    for media in _media_contents(el):
        mime = media.get("type", "")
        medium = media.get("medium", "")
        if _is_image(mime, medium):
            continue
        item = _enclosure(media.get("url"), mime or (medium and f"{medium}/*"), media.get("fileSize"), base)
        if item:
            out.append(item)
    seen: set[str] = set()
    unique = []
    for item in out:
        if item["url"] not in seen:
            seen.add(item["url"])
            unique.append(item)
    return unique


# ---------------------------------------------------------------------------
# Item normalization
# ---------------------------------------------------------------------------


def _make_item(
    feed: dict[str, Any],
    *,
    base: str,
    guid: str | None,
    title: str | None,
    link: str | None,
    author: str | None,
    published: str | None,
    updated: str | None,
    summary_html: str | None,
    content_html: str | None,
    categories: list[str],
    enclosures: list[dict],
    image: str | None,
    max_content_chars: int,
    include_html: bool,
    content_plain: str | None = None,
    duration: str | None = None,
) -> dict[str, Any]:
    content_text = html_to_text(content_html) if content_html else html_to_text_plain(content_plain)
    summary_text = html_to_text(summary_html) if summary_html else ""
    content_text = content_text or summary_text
    summary_text = summary_text or content_text
    published_at = parse_datetime(published)
    updated_at = parse_datetime(updated)
    item = {
        "recordType": "item",
        "feedFormat": feed["format"],
        "feedTitle": feed.get("title"),
        "feedUrl": feed.get("feedUrl"),
        "feedLink": feed.get("link"),
        "guid": (guid or "").strip() or None,
        "title": html_to_text(title) if title else None,
        "url": link,
        "author": html_to_text(author) if author else None,
        "publishedAt": published_at or updated_at,
        "updatedAt": updated_at,
        "summary": truncate(summary_text, min(SUMMARY_MAX_CHARS, max_content_chars)),
        "content": truncate(content_text, max_content_chars),
        "categories": _dedupe([html_to_text(c) for c in categories if c]),
        "imageUrl": image or _first_img(content_html or summary_html, base),
        "enclosures": enclosures,
        "duration": (duration or "").strip() or None,
    }
    if include_html:
        item["contentHtml"] = content_html or summary_html or None
    return strip_none(item)


def html_to_text_plain(text: str | None) -> str:
    if not text:
        return ""
    return "\n".join(line.strip() for line in str(text).splitlines() if line.strip())


# ---------------------------------------------------------------------------
# RSS 2.0
# ---------------------------------------------------------------------------


def _atom_link_href(el: ET.Element, rels: tuple[str, ...] = ("alternate", "")) -> str | None:
    for link in el.findall(_q(ATOM, "link")):
        if link.get("rel", "") in rels and link.get("href"):
            return link.get("href")
    return None


def _parse_rss2(root: ET.Element, source_url: str, max_chars: int, include_html: bool) -> dict[str, Any]:
    channel = root.find("channel")
    if channel is None:
        channel = root
    feed_link = _findtext(channel, "link") or _atom_link_href(channel) or None
    feed = {
        "format": "rss2",
        "title": html_to_text(_findtext(channel, "title")) or None,
        "link": _abs(feed_link, source_url),
        "description": html_to_text(_findtext(channel, "description")) or None,
        "feedUrl": source_url,
    }
    channel_author = _findtext(channel, _q(ITUNES, "author"), "managingEditor", _q(DC, "creator")) or None
    elements = channel.findall("item") or root.findall("item")
    items = []
    for it in elements:
        base = source_url
        guid_el = it.find("guid")
        guid = _raw(guid_el) or None
        link = _findtext(it, "link") or _atom_link_href(it)
        if not link and guid and guid_el is not None:
            if guid_el.get("isPermaLink", "true").lower() != "false" and guid.startswith(("http://", "https://")):
                link = guid
        categories = [_raw(c) for c in it.findall("category")] + [_raw(c) for c in it.findall(_q(DC, "subject"))]
        items.append(
            _make_item(
                feed,
                base=base,
                guid=guid,
                title=_findtext(it, "title", _q(MEDIA, "title")),
                link=_abs(link, base),
                author=_findtext(it, "author", _q(DC, "creator"), _q(ITUNES, "author")) or channel_author,
                published=_findtext(it, "pubDate", _q(DC, "date"), _q(ATOM, "published"), _q(ATOM, "updated")),
                updated=_findtext(it, _q(ATOM, "updated")) or None,
                summary_html=_findtext(it, "description", _q(ITUNES, "summary"), _q(MEDIA, "description")),
                content_html=_findtext(it, _q(CONTENT, "encoded")),
                categories=categories,
                enclosures=_rss_enclosures(it, base),
                image=_media_image(it, base),
                max_content_chars=max_chars,
                include_html=include_html,
                duration=_findtext(it, _q(ITUNES, "duration")) or None,
            )
        )
    feed["items"] = items
    return feed


# ---------------------------------------------------------------------------
# RSS 1.0 / RDF
# ---------------------------------------------------------------------------


def _parse_rdf(root: ET.Element, source_url: str, max_chars: int, include_html: bool) -> dict[str, Any]:
    ns = RSS1 if root.find(_q(RSS1, "channel")) is not None or root.find(_q(RSS1, "item")) is not None else RSS09
    channel = root.find(_q(ns, "channel"))
    chan = channel if channel is not None else root
    feed = {
        "format": "rss1",
        "title": html_to_text(_findtext(chan, _q(ns, "title"))) or None,
        "link": _abs(_findtext(chan, _q(ns, "link")) or None, source_url),
        "description": html_to_text(_findtext(chan, _q(ns, "description"))) or None,
        "feedUrl": source_url,
    }
    elements = root.findall(_q(ns, "item")) or chan.findall(_q(ns, "item"))
    items = []
    for it in elements:
        link = _findtext(it, _q(ns, "link")) or it.get(_q(RDF, "about"))
        items.append(
            _make_item(
                feed,
                base=source_url,
                guid=it.get(_q(RDF, "about")) or link,
                title=_findtext(it, _q(ns, "title")),
                link=_abs(link, source_url),
                author=_findtext(it, _q(DC, "creator")) or None,
                published=_findtext(it, _q(DC, "date")) or None,
                updated=None,
                summary_html=_findtext(it, _q(ns, "description")),
                content_html=_findtext(it, _q(CONTENT, "encoded")),
                categories=[_raw(c) for c in it.findall(_q(DC, "subject"))],
                enclosures=_rss_enclosures(it, source_url),
                image=_media_image(it, source_url),
                max_content_chars=max_chars,
                include_html=include_html,
            )
        )
    feed["items"] = items
    return feed


# ---------------------------------------------------------------------------
# Atom 1.0
# ---------------------------------------------------------------------------


def _atom_text(el: ET.Element | None) -> tuple[str, bool]:
    """Return (value, is_html) for an Atom text construct."""
    if el is None:
        return "", False
    kind = (el.get("type") or "text").lower()
    if kind == "xhtml" or len(el):
        inner = el
        children = list(el)
        if len(children) == 1 and _local(children[0].tag) == "div" and not (el.text or "").strip():
            inner = children[0]
        return _inner_xml(inner).strip(), True
    if kind in ("html", "text/html"):
        return (el.text or "").strip(), True
    return (el.text or "").strip(), False


def _parse_atom(root: ET.Element, source_url: str, max_chars: int, include_html: bool) -> dict[str, Any]:
    ns = ATOM if root.tag.startswith("{" + ATOM) else ""

    def a(name: str) -> str:
        return _q(ns, name)

    feed_base = urljoin(source_url, root.get(XML_BASE)) if root.get(XML_BASE) else source_url

    def pick_link(el: ET.Element, base: str) -> str | None:
        links = el.findall(a("link"))
        for link in links:
            if link.get("rel", "alternate") == "alternate" and link.get("href"):
                return _abs(link.get("href"), base)
        for link in links:
            if link.get("rel") not in ("self", "enclosure", "replies", "edit", "hub") and link.get("href"):
                return _abs(link.get("href"), base)
        return None

    def names(el: ET.Element) -> str | None:
        found = [_findtext(au, a("name")) for au in el.findall(a("author"))]
        found = [n for n in found if n]
        return ", ".join(found) if found else None

    title_text, title_html = _atom_text(root.find(a("title")))
    subtitle, _ = _atom_text(root.find(a("subtitle")))
    feed = {
        "format": "atom",
        "title": (html_to_text(title_text) if title_html else title_text) or None,
        "link": pick_link(root, feed_base),
        "description": html_to_text(subtitle) or None,
        "feedUrl": source_url,
    }
    feed_author = names(root)
    items = []
    for entry in root.findall(a("entry")):
        base = urljoin(feed_base, entry.get(XML_BASE)) if entry.get(XML_BASE) else feed_base
        etitle, etitle_html = _atom_text(entry.find(a("title")))
        summary, summary_is_html = _atom_text(entry.find(a("summary")))
        content_el = entry.find(a("content"))
        content, content_is_html = ("", False) if content_el is not None and content_el.get("src") else _atom_text(
            content_el
        )
        enclosures = []
        for link in entry.findall(a("link")):
            if link.get("rel") == "enclosure":
                enc = _enclosure(link.get("href"), link.get("type"), link.get("length"), base, link.get("title"))
                if enc:
                    enclosures.append(enc)
        for enc in _rss_enclosures(entry, base):
            if all(e["url"] != enc["url"] for e in enclosures):
                enclosures.append(enc)
        categories = [c.get("label") or c.get("term") or "" for c in entry.findall(a("category"))]
        image = _media_image(entry, base)
        if not image:
            for enc in enclosures:
                if _is_image(enc.get("type", "")):
                    image = enc["url"]
                    break
        items.append(
            _make_item(
                feed,
                base=base,
                guid=_findtext(entry, a("id")) or None,
                title=etitle if etitle_html else html.escape(etitle, quote=False),
                link=pick_link(entry, base),
                author=names(entry) or _findtext(entry, _q(DC, "creator")) or feed_author,
                published=_findtext(entry, a("published"), a("issued")) or None,
                updated=_findtext(entry, a("updated"), a("modified")) or None,
                summary_html=summary if summary_is_html else html.escape(summary, quote=False),
                content_html=content if content_is_html else None,
                content_plain=None if content_is_html else content,
                categories=categories,
                enclosures=enclosures,
                image=image,
                max_content_chars=max_chars,
                include_html=include_html,
            )
        )
    feed["items"] = items
    return feed


# ---------------------------------------------------------------------------
# JSON Feed
# ---------------------------------------------------------------------------


def _json_authors(obj: dict) -> str | None:
    authors = obj.get("authors")
    found: list[str] = []
    if isinstance(authors, list):
        found = [str(a.get("name")).strip() for a in authors if isinstance(a, dict) and a.get("name")]
    if not found and isinstance(obj.get("author"), dict) and obj["author"].get("name"):
        found = [str(obj["author"]["name"]).strip()]
    return ", ".join(found) if found else None


def _str(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text or None


def _parse_json_feed(data: Any, source_url: str, max_chars: int, include_html: bool) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise FeedParseError("invalid_feed", "JSON document is not a JSON Feed object")
    version = str(data.get("version") or "")
    if not (version.startswith("https://jsonfeed.org/version/") or isinstance(data.get("items"), list)):
        raise FeedParseError("invalid_feed", "JSON document is not a JSON Feed (no version/items)")
    raw_items = data.get("items")
    if not isinstance(raw_items, list):
        raise FeedParseError("invalid_feed", "JSON Feed has no 'items' array")
    base = _str(data.get("feed_url")) or source_url
    feed = {
        "format": "jsonfeed",
        "title": _str(data.get("title")),
        "link": _abs(_str(data.get("home_page_url")), source_url),
        "description": _str(data.get("description")),
        "feedUrl": source_url,
    }
    feed_author = _json_authors(data)
    items = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        enclosures = []
        for att in raw.get("attachments") or []:
            if isinstance(att, dict):
                enc = _enclosure(_str(att.get("url")), _str(att.get("mime_type")), att.get("size_in_bytes"), base,
                                 _str(att.get("title")))
                if enc:
                    enclosures.append(enc)
        tags = [str(t) for t in raw.get("tags") or [] if isinstance(t, (str, int, float))]
        image = _abs(_str(raw.get("image")) or _str(raw.get("banner_image")), base)
        title = _str(raw.get("title"))
        items.append(
            _make_item(
                feed,
                base=base,
                guid=_str(raw.get("id")),
                title=html.escape(title, quote=False) if title else None,
                link=_abs(_str(raw.get("url")) or _str(raw.get("external_url")), base),
                author=_json_authors(raw) or feed_author,
                published=_str(raw.get("date_published")),
                updated=_str(raw.get("date_modified")),
                summary_html=html.escape(_str(raw.get("summary")) or "", quote=False) or None,
                content_html=_str(raw.get("content_html")),
                content_plain=_str(raw.get("content_text")),
                categories=tags,
                enclosures=enclosures,
                image=image,
                max_content_chars=max_chars,
                include_html=include_html,
            )
        )
    feed["items"] = items
    return feed


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_feed(
    raw_text: str | bytes | None,
    source_url: str,
    max_content_chars: int = 4000,
    include_html: bool = False,
) -> dict[str, Any]:
    """Parse any supported feed format into ``{format, title, link, description, feedUrl, items}``.

    Raises ``FeedParseError("invalid_feed", ...)`` for anything that is not a feed.
    """
    if raw_text is None:
        raise FeedParseError("invalid_feed", "Empty response")
    if isinstance(raw_text, bytes):
        raw_text = raw_text.decode("utf-8", errors="replace")
    text = raw_text.lstrip("﻿ \t\r\n")
    if not text:
        raise FeedParseError("invalid_feed", "Empty response")
    if text[0] in "{[":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise FeedParseError("invalid_feed", f"Malformed JSON: {exc}") from None
        return _parse_json_feed(data, source_url, max_content_chars, include_html)
    if not text.startswith("<"):
        raise FeedParseError("invalid_feed", "Response is neither XML nor JSON")
    root = _parse_xml(text)
    name = _local(root.tag).lower()
    if name == "rss" or (name == "channel" and not root.tag.startswith("{")):
        return _parse_rss2(root, source_url, max_content_chars, include_html)
    if name == "feed" and root.tag in (_q(ATOM, "feed"), "feed"):
        return _parse_atom(root, source_url, max_content_chars, include_html)
    if name == "rdf" or root.tag in (_q(RSS1, "channel"),):
        return _parse_rdf(root, source_url, max_content_chars, include_html)
    if name == "html":
        raise FeedParseError("invalid_feed", "Document is an HTML page, not a feed")
    raise FeedParseError("invalid_feed", f"Unsupported XML root element <{name}>")
