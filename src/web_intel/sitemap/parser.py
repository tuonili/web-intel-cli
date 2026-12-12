"""Pure parsing functions: robots.txt, XML sitemaps, RSS/Atom feeds, text URL lists."""

from __future__ import annotations

import math
import re
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import date
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional

from .client import SitemapClientError, decompress_if_gzip

SITEMAP_TYPES = ("urlset", "sitemapindex", "rss", "atom", "text", "empty")

_LOC_RE = re.compile(
    rb"<(?:[\w.-]+:)?loc\s*>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</(?:[\w.-]+:)?loc\s*>", re.I | re.S
)
_SITEMAPINDEX_RE = re.compile(rb"<(?:[\w.-]+:)?sitemapindex[\s>]", re.I)
_ENTITY_RE = re.compile(rb"<!ENTITY", re.I)
_URL_LINE_RE = re.compile(r"^https?://\S+$", re.I)
_DATE_PREFIX_RE = re.compile(r"^\s*(\d{4})(?:-(\d{1,2})(?:-(\d{1,2}))?)?(?![\d])")
_RDF_ABOUT = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about"
_XML_ENTITY_RE = re.compile(r"&(?:(amp|lt|gt|quot|apos)|#([0-9]+)|#[xX]([0-9a-fA-F]+));")
_XML_ENTITIES = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}


def _xml_unescape(text: str) -> str:
    """Decode only the five XML entities and numeric character references.

    ``html.unescape`` would also decode legacy HTML entities that lack a trailing ``;``
    (``&times=1`` -> ``×=1``) and silently corrupt query strings in malformed sitemaps.
    """

    def _replace(match):
        if match.group(1):
            return _XML_ENTITIES[match.group(1)]
        try:
            code = int(match.group(2)) if match.group(2) else int(match.group(3), 16)
            return chr(code)
        except (ValueError, OverflowError):
            return match.group(0)

    return _XML_ENTITY_RE.sub(_replace, text)


# --------------------------------------------------------------------------- coercion helpers


def strip_none(value: Any) -> Any:
    """Recursively drop ``None`` values from dicts and lists."""
    if isinstance(value, dict):
        return {str(k): strip_none(v) for k, v in value.items() if v is not None}
    if isinstance(value, (list, tuple)):
        return [strip_none(v) for v in value if v is not None]
    return value


def clean_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def to_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def to_int(value: Any) -> Optional[int]:
    number = to_float(value)
    return int(number) if number is not None else None


def absolutize(url: Any, base: Optional[str] = None) -> Optional[str]:
    """Resolve ``url`` against ``base``; return it only if it is an absolute http(s) URL."""
    text = clean_str(url)
    if text is None:
        return None
    joined = urllib.parse.urljoin(base, text) if base else text
    parsed = urllib.parse.urlsplit(joined)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return joined


def normalize_lastmod(value: Any) -> Optional[str]:
    """Keep ISO-like dates as found; convert RFC 822 feed dates to ISO 8601."""
    text = clean_str(value)
    if text is None:
        return None
    if _DATE_PREFIX_RE.match(text):
        return text
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        parsed = None
    return parsed.isoformat() if parsed is not None else text


def parse_date(value: Any) -> Optional[date]:
    """Date part of a lastmod/feed date (``YYYY``, ``YYYY-MM``, ``YYYY-MM-DD[Thh:mm...]``, RFC 822)."""
    text = normalize_lastmod(value)
    if text is None:
        return None
    match = _DATE_PREFIX_RE.match(text)
    if not match:
        return None
    year, month, day = match.group(1), match.group(2) or "1", match.group(3) or "1"
    try:
        return date(int(year), int(month), int(day))
    except ValueError:
        return None


# --------------------------------------------------------------------------- robots.txt


def parse_robots_txt(text: Any, base_url: str = "") -> Dict[str, Any]:
    """Parse robots.txt into ``{"sitemaps": [...], "rules": [{userAgent, allow, disallow, crawlDelay}]}``.

    Consecutive ``User-agent`` lines form one group sharing the following rules; the same
    agent appearing in several groups is merged. ``Sitemap`` URLs are resolved against
    ``base_url`` and de-duplicated. ``crawlDelay`` is ``None`` when not set.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    text = (text or "").lstrip("\ufeff")

    sitemaps: List[str] = []
    rules: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    current: List[str] = []
    last_was_agent = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower().replace("_", "-")
        value = value.strip()

        if key in ("sitemap", "site-map"):
            url = absolutize(value, base_url)
            if url and url not in sitemaps:
                sitemaps.append(url)
            continue

        if key in ("user-agent", "useragent"):
            if not last_was_agent:
                current = []
            last_was_agent = True
            if value:
                agent_key = value.lower()
                if agent_key not in rules:
                    rules[agent_key] = {"userAgent": value, "allow": [], "disallow": [], "crawlDelay": None}
                    order.append(agent_key)
                if agent_key not in current:
                    current.append(agent_key)
            continue

        last_was_agent = False
        if not current:
            continue  # directive outside any group
        if key in ("allow", "disallow"):
            if not value:
                continue  # empty Disallow = allow everything; nothing to record
            for agent_key in current:
                bucket = rules[agent_key][key]
                if value not in bucket:
                    bucket.append(value)
        elif key == "crawl-delay":
            delay = to_float(value)
            if delay is not None and delay >= 0:
                for agent_key in current:
                    rules[agent_key]["crawlDelay"] = delay

    return {"sitemaps": sitemaps, "rules": [rules[k] for k in order]}


# --------------------------------------------------------------------------- sitemaps & feeds


def _result(kind: str, urls=None, sitemaps=None, recovered: bool = False) -> Dict[str, Any]:
    result: Dict[str, Any] = {"type": kind, "urls": list(urls or []), "sitemaps": list(sitemaps or [])}
    if recovered:
        result["recovered"] = True
    return result


def _local(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""  # comments / processing instructions
    return tag.rsplit("}", 1)[-1].split(":")[-1].lower()


def _text(el: Optional[ET.Element]) -> Optional[str]:
    if el is None:
        return None
    return clean_str("".join(el.itertext()))


def _children(el: ET.Element, name: str) -> List[ET.Element]:
    return [child for child in el if _local(child.tag) == name]


def _child(el: ET.Element, name: str) -> Optional[ET.Element]:
    for child in el:
        if _local(child.tag) == name:
            return child
    return None


def _child_text(el: ET.Element, *names: str) -> Optional[str]:
    for name in names:
        value = _text(_child(el, name))
        if value:
            return value
    return None


def _parse_url_element(el: ET.Element, base: str) -> Optional[Dict[str, Any]]:
    loc = absolutize(_child_text(el, "loc"), base)
    if not loc:
        return None
    entry: Dict[str, Any] = {
        "loc": loc,
        "lastmod": _child_text(el, "lastmod"),
        "changefreq": _child_text(el, "changefreq"),
        "priority": _child_text(el, "priority"),
    }
    images: List[str] = []
    for image in _children(el, "image"):
        image_url = absolutize(_child_text(image, "loc"), base)
        if image_url and image_url not in images:
            images.append(image_url)
    alternates: List[Dict[str, Any]] = []
    for link in _children(el, "link"):
        if (link.get("rel") or "").lower() != "alternate":
            continue
        href = absolutize(link.get("href"), base)
        if href:
            alternates.append({"hreflang": clean_str(link.get("hreflang")), "href": href})
    news = _child(el, "news")
    if news is not None:
        entry["title"] = _child_text(news, "title")
        if not entry["lastmod"]:
            entry["lastmod"] = _child_text(news, "publication_date")
    entry["imageUrls"] = images
    entry["alternates"] = alternates
    return entry


def _parse_sitemap_element(el: ET.Element, base: str) -> Optional[Dict[str, Any]]:
    loc = absolutize(_child_text(el, "loc"), base)
    if not loc:
        return None
    return {"loc": loc, "lastmod": _child_text(el, "lastmod")}


def _rss_link(item: ET.Element) -> Optional[str]:
    for link in _children(item, "link"):
        value = _text(link) or clean_str(link.get("href"))
        if value:
            return value
    guid = _child(item, "guid")
    if guid is not None and (guid.get("isPermaLink") or "true").lower() != "false":
        value = _text(guid)
        if value:
            return value
    return clean_str(item.get(_RDF_ABOUT))


def _parse_rss_item(item: ET.Element, base: str) -> Optional[Dict[str, Any]]:
    loc = absolutize(_rss_link(item), base)
    if not loc:
        return None
    return {
        "loc": loc,
        "lastmod": _child_text(item, "pubdate", "date", "updated", "published"),
        "title": _child_text(item, "title"),
    }


def _parse_atom_entry(entry: ET.Element, base: str) -> Optional[Dict[str, Any]]:
    href: Optional[str] = None
    fallback: Optional[str] = None
    for link in _children(entry, "link"):
        value = clean_str(link.get("href")) or _text(link)
        if not value:
            continue
        rel = (link.get("rel") or "alternate").lower()
        if rel == "alternate":
            href = value
            break
        if fallback is None and rel not in ("self", "edit", "enclosure", "replies"):
            fallback = value
    loc = absolutize(href or fallback, base)
    if not loc:
        return None
    return {
        "loc": loc,
        "lastmod": _child_text(entry, "updated", "published"),
        "title": _child_text(entry, "title"),
    }


def _looks_like_html(data: bytes) -> bool:
    head = data[:4096].lower()
    return b"<html" in head or b"<!doctype html" in head


def _recover_locs(data: bytes, source_url: str) -> Optional[Dict[str, Any]]:
    """Regex fallback for malformed XML (e.g. unescaped ``&``) - recovers ``<loc>`` values."""
    matches = _LOC_RE.findall(data)
    if not matches:
        if _looks_like_html(data):
            raise SitemapClientError(
                "Got an HTML page instead of a sitemap", kind="unsupported_format", url=source_url
            )
        return None
    entries = []
    for raw in matches:
        loc = absolutize(_xml_unescape(raw.decode("utf-8", errors="replace")), source_url)
        if loc:
            entries.append({"loc": loc})
    if _SITEMAPINDEX_RE.search(data[:4096]):
        return _result("sitemapindex", sitemaps=entries, recovered=True)
    return _result("urlset", urls=entries, recovered=True)


def _parse_xml(data: bytes, source_url: str) -> Dict[str, Any]:
    if _ENTITY_RE.search(data):
        raise SitemapClientError("XML entity declarations are not allowed", kind="invalid_xml", url=source_url)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        recovered = _recover_locs(data, source_url)
        if recovered is not None:
            return recovered
        raise SitemapClientError(f"Invalid XML: {exc}", kind="invalid_xml", url=source_url) from exc

    name = _local(root.tag)
    if name == "urlset":
        urls = [_parse_url_element(el, source_url) for el in _children(root, "url")]
        return _result("urlset", urls=[u for u in urls if u])
    if name == "sitemapindex":
        maps = [_parse_sitemap_element(el, source_url) for el in _children(root, "sitemap")]
        return _result("sitemapindex", sitemaps=[m for m in maps if m])
    if name in ("rss", "rdf"):
        items = [_parse_rss_item(el, source_url) for el in root.iter() if _local(el.tag) == "item"]
        return _result("rss", urls=[i for i in items if i])
    if name == "feed":
        entries = [_parse_atom_entry(el, source_url) for el in root.iter() if _local(el.tag) == "entry"]
        return _result("atom", urls=[e for e in entries if e])
    if name == "html":
        raise SitemapClientError("Got an HTML page instead of a sitemap", kind="unsupported_format", url=source_url)

    # Unknown root element: salvage any <url>/<loc> structures before giving up.
    url_elements = [el for el in root.iter() if _local(el.tag) == "url"]
    urls = [_parse_url_element(el, source_url) for el in url_elements]
    urls = [u for u in urls if u]
    if urls:
        return _result("urlset", urls=urls, recovered=True)
    raise SitemapClientError(f"Unsupported XML document <{name}>", kind="unsupported_format", url=source_url)


def _parse_text(data: bytes, source_url: str) -> Dict[str, Any]:
    text = data.decode("utf-8", errors="replace")
    urls = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#") or not _URL_LINE_RE.match(candidate):
            continue
        loc = absolutize(candidate, source_url)
        if loc:
            urls.append({"loc": loc})
    if not urls:
        raise SitemapClientError(
            "Document is neither XML nor a plain-text URL list", kind="unsupported_format", url=source_url
        )
    return _result("text", urls=urls)


def parse_sitemap_bytes(raw_bytes: Any, source_url: str = "") -> Dict[str, Any]:
    """Parse a sitemap-like document.

    Detects ``<urlset>``, ``<sitemapindex>``, RSS (``<item><link>``), Atom
    (``<entry><link href>``) and plain-text URL lists; gunzips ``\\x1f\\x8b`` data.
    Returns ``{"type", "urls": [entry], "sitemaps": [entry]}`` where each entry has
    ``loc`` plus optional ``lastmod``, ``changefreq``, ``priority``, ``title``,
    ``imageUrls``, ``alternates``. Raises :class:`SitemapClientError`
    (``invalid_gzip``/``invalid_xml``/``unsupported_format``) when nothing is usable.
    """
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8")
    else:
        data = bytes(raw_bytes or b"")
    data = decompress_if_gzip(data, url=source_url)
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    data = data.strip()
    if not data:
        return _result("empty")
    if data[:1] == b"<":
        return _parse_xml(data, source_url)
    return _parse_text(data, source_url)


# --------------------------------------------------------------------------- records


def normalize_url_record(
    entry: Dict[str, Any],
    source_sitemap: Optional[str] = None,
    sitemap_type: Optional[str] = None,
    depth: Optional[int] = None,
    record_type: str = "url",
) -> Dict[str, Any]:
    """Build a schema-clean dataset record from a parsed entry.

    Scalars are coerced (``priority`` -> float clamped to 0..1, ``depth`` -> int, strings
    stripped), empty lists/strings become absent and all ``None`` values are removed.
    """
    entry = entry or {}
    priority = to_float(entry.get("priority"))
    if priority is not None:
        priority = round(min(max(priority, 0.0), 1.0), 4)
    changefreq = clean_str(entry.get("changefreq"))
    images = [u for u in (clean_str(x) for x in entry.get("imageUrls") or []) if u]
    alternates = []
    for alt in entry.get("alternates") or []:
        if isinstance(alt, dict) and clean_str(alt.get("href")):
            alternates.append(
                strip_none({"hreflang": clean_str(alt.get("hreflang")), "href": clean_str(alt.get("href"))})
            )
    record = {
        "recordType": record_type,
        "url": clean_str(entry.get("loc") or entry.get("url")) or "",
        "lastmod": normalize_lastmod(entry.get("lastmod")),
        "changefreq": changefreq.lower() if changefreq else None,
        "priority": priority,
        "title": clean_str(entry.get("title")),
        "imageUrls": images or None,
        "alternates": alternates or None,
        "sourceSitemap": clean_str(source_sitemap),
        "sitemapType": clean_str(sitemap_type),
        "depth": to_int(depth),
    }
    return strip_none(record)
