"""Shared helpers: record cleaning, SSRF guard, date parsing and HTML-to-text."""

from __future__ import annotations

import html
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from ..netguard import blocked_host_reason


class InvalidUrlError(ValueError):
    """Raised when a URL is not a public http(s) URL."""


# ---------------------------------------------------------------------------
# Record cleaning
# ---------------------------------------------------------------------------

def strip_none(obj: Any) -> Any:
    """Recursively remove ``None`` values, empty strings, empty lists and empty dicts."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for key, value in obj.items():
            value = strip_none(value)
            if value is None or value == "" or value == [] or value == {}:
                continue
            cleaned[key] = value
        return cleaned
    if isinstance(obj, (list, tuple)):
        out = []
        for value in obj:
            value = strip_none(value)
            if value is None or value == "" or value == [] or value == {}:
                continue
            out.append(value)
        return out
    return obj


# ---------------------------------------------------------------------------
# SSRF guard
# ---------------------------------------------------------------------------

def validate_public_http_url(url: str, allow_private: bool = False) -> str:
    """Return the stripped URL if it is a public http(s) URL, else raise ``InvalidUrlError``.

    ``allow_private`` disables the host/IP checks (scheme checks still apply). It is only meant for
    local development/tests and is enabled via the ``WEB_INTEL_ALLOW_PRIVATE_NETWORK=1`` env var.
    """
    if not isinstance(url, str) or not url.strip():
        raise InvalidUrlError("URL is empty")
    url = url.strip()
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise InvalidUrlError(f"Malformed URL: {url}") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise InvalidUrlError(f"Only http/https URLs are allowed: {url}")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise InvalidUrlError(f"URL has no host: {url}")
    if allow_private:
        return url
    reason = blocked_host_reason(host)
    if reason:
        raise InvalidUrlError(f"{reason}: {url}")
    return url


# ---------------------------------------------------------------------------
# Dates
# ---------------------------------------------------------------------------

_ISO_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})"
    r"(?:[T ](?P<h>\d{2}):(?P<m>\d{2})(?::(?P<s>\d{2})(?:[.,](?P<frac>\d+))?)?)?"
    r"\s*(?P<tz>Z|z|UTC|GMT|[+-]\d{2}:?\d{2}|[+-]\d{2})?$"
)


def _to_utc_string(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(raw: str) -> datetime | None:
    match = _ISO_RE.match(raw.strip())
    if not match:
        return None
    try:
        year, month, day = (int(p) for p in match.group("date").split("-"))
        hour = int(match.group("h") or 0)
        minute = int(match.group("m") or 0)
        second = int(match.group("s") or 0)
        frac = match.group("frac") or "0"
        micro = int((frac + "000000")[:6])
        tz_raw = match.group("tz")
        tz = timezone.utc
        if tz_raw and tz_raw.upper() not in ("Z", "UTC", "GMT"):
            sign = 1 if tz_raw[0] == "+" else -1
            digits = tz_raw[1:].replace(":", "")
            off_h = int(digits[:2])
            off_m = int(digits[2:4] or 0)
            tz = timezone(sign * timedelta(hours=off_h, minutes=off_m))
        if second == 60:
            second = 59
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)
    except (ValueError, OverflowError):
        return None


def parse_datetime_obj(raw: Any) -> datetime | None:
    """Parse RFC-2822/822 or ISO-8601 into an aware UTC ``datetime`` (or ``None``)."""
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    text = str(raw).strip()
    if not text:
        return None
    dt = _parse_iso(text)
    if dt is None:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            dt = None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_datetime(raw: Any) -> str | None:
    """Return ``YYYY-MM-DDTHH:MM:SSZ`` (UTC) for RFC-2822 or ISO-8601 input, or ``None``."""
    dt = parse_datetime_obj(raw)
    return _to_utc_string(dt) if dt else None


_RELATIVE_RE = re.compile(r"^\s*(\d+)\s*(m|min|mins|h|hr|hrs|d|day|days|w|wk|wks|week|weeks)\s*$", re.I)


def parse_since(since_str: str | None, now: datetime | None = None) -> datetime | None:
    """Parse ``30m`` / ``24h`` / ``7d`` / ``2w`` or an ISO-8601 timestamp into an aware UTC datetime.

    Returns ``None`` for empty input; raises ``ValueError`` for unparseable input.
    """
    if since_str is None or not str(since_str).strip():
        return None
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    match = _RELATIVE_RE.match(str(since_str))
    if match:
        amount = int(match.group(1))
        unit = match.group(2).lower()[0]
        delta = {
            "m": timedelta(minutes=amount),
            "h": timedelta(hours=amount),
            "d": timedelta(days=amount),
            "w": timedelta(weeks=amount),
        }[unit]
        return now.astimezone(timezone.utc) - delta
    dt = parse_datetime_obj(since_str)
    if dt is None:
        raise ValueError(f"Invalid 'since' value: {since_str!r}")
    return dt


# ---------------------------------------------------------------------------
# HTML -> text
# ---------------------------------------------------------------------------

_BLOCK_TAGS = {
    "p", "div", "br", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "table",
    "blockquote", "pre", "section", "article", "header", "footer", "figure", "figcaption", "hr",
}
_SKIP_TAGS = {"script", "style", "noscript", "template", "head", "svg"}


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        # Entities are decoded exactly once via html.unescape in the handlers below, so an
        # escaped literal such as "&amp;lt;b&amp;gt;" stays "&lt;b&gt;" instead of being double-decoded.
        super().__init__(convert_charrefs=False)
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_entityref(self, name: str) -> None:
        if not self._skip_depth:
            self.parts.append(html.unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if not self._skip_depth:
            self.parts.append(html.unescape(f"&#{name};"))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_depth:
            self.parts.append(data)


def normalize_whitespace(text: str) -> str:
    lines = [re.sub(r"[ \t\r\f\v ]+", " ", line).strip() for line in text.split("\n")]
    out = "\n".join(line for line in lines if line)
    return out.strip()


def html_to_text(raw_html: str | None) -> str:
    """Convert an HTML fragment into clean, whitespace-normalized plain text."""
    if not raw_html:
        return ""
    text = str(raw_html)
    if "<" not in text and "&" not in text:
        return normalize_whitespace(text)
    parser = _TextExtractor()
    try:
        parser.feed(text)
        parser.close()
        result = "".join(parser.parts)
    except Exception:  # pragma: no cover - HTMLParser is very lenient
        result = html.unescape(re.sub(r"<[^>]+>", " ", text))
    return normalize_whitespace(result)


def truncate(text: str, max_chars: int) -> str:
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    cut = text[: max_chars - 1].rstrip()
    return cut + "…"


def now_utc_iso() -> str:
    return _to_utc_string(datetime.now(timezone.utc))
