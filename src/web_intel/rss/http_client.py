"""Pure-stdlib HTTP client with SSRF-checked redirects, decompression, size cap and retries."""

from __future__ import annotations

import gzip
import re
import socket
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping
from urllib.parse import urljoin, urlsplit

from ..netguard import BlockedURLError, ensure_public_resolution, private_network_allowed
from .utils import InvalidUrlError, validate_public_http_url

MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_REDIRECTS = 5
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; web-intel-cli/0.1; +https://tuonili.github.io/b2b-intel/)",
    "Accept": (
        "application/rss+xml, application/atom+xml, application/feed+json, application/rdf+xml, "
        "application/json;q=0.9, application/xml;q=0.9, text/xml;q=0.9, text/html;q=0.8, */*;q=0.5"
    ),
    "Accept-Encoding": "gzip, deflate",
    "Accept-Language": "en-US,en;q=0.8",
}

# transport(method, url, headers, body, timeout) -> (status, final_url, headers, body_bytes_or_str)
Transport = Callable[[str, str, Mapping[str, str], Any, float], tuple]


class FeedFetchError(Exception):
    """Categorized fetch error: invalid_url, http_error, rate_limited, timeout, payload_too_large."""

    def __init__(self, category: str, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.category = category
        self.message = message
        self.status = status

    def __str__(self) -> str:
        return f"[{self.category}] {self.message}"


class _RetryableTimeout(Exception):
    pass


@dataclass
class HttpResponse:
    status: int
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def text(self) -> str:
        return decode_body(self.body, self.headers.get("content-type", ""))


_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([\w.:-]+)", re.I)
_XML_ENC_RE = re.compile(rb"^\s*<\?xml[^>]*encoding\s*=\s*[\"']([\w.:-]+)[\"']", re.I)


def decode_body(body: bytes | str, content_type: str = "") -> str:
    if isinstance(body, str):
        return body
    if body.startswith(b"\xef\xbb\xbf"):
        return body[3:].decode("utf-8", errors="replace")
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        return body.decode("utf-16", errors="replace")
    candidates: list[str] = []
    match = _CHARSET_RE.search(content_type or "")
    if match:
        candidates.append(match.group(1))
    xml_match = _XML_ENC_RE.match(body[:200])
    if xml_match:
        candidates.append(xml_match.group(1).decode("ascii", errors="ignore"))
    candidates.append("utf-8")
    for enc in candidates:
        try:
            return body.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def _decompress(body: bytes, encoding: str, max_bytes: int) -> bytes:
    encoding = (encoding or "").lower().strip()
    if not body or encoding in ("", "identity"):
        return body
    try:
        if "gzip" in encoding:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif "deflate" in encoding:
            try:
                dec = zlib.decompressobj()
                out = dec.decompress(body, max_bytes + 1)
                if len(out) > max_bytes:
                    raise FeedFetchError("payload_too_large", f"Decompressed response exceeds {max_bytes} bytes")
                return out
            except zlib.error:
                dec = zlib.decompressobj(-zlib.MAX_WBITS)
        else:
            return body
        out = dec.decompress(body, max_bytes + 1)
    except (zlib.error, gzip.BadGzipFile, OSError):
        # Some servers lie about Content-Encoding; fall back to the raw bytes.
        return body
    if len(out) > max_bytes:
        raise FeedFetchError("payload_too_large", f"Decompressed response exceeds {max_bytes} bytes")
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401, ANN001
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def default_transport(
    method: str, url: str, headers: Mapping[str, str], body: Any, timeout: float
) -> tuple[int, str, dict[str, str], bytes]:
    """urllib-based transport that does NOT follow redirects (the client does, with SSRF checks)."""
    if not private_network_allowed():
        try:
            ensure_public_resolution(urlsplit(url).hostname or "")
        except BlockedURLError as exc:
            raise FeedFetchError("invalid_url", str(exc)) from exc
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=dict(headers), method=method)
    try:
        resp = _OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        resp = exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (socket.timeout, TimeoutError)):
            raise _RetryableTimeout(str(exc.reason)) from exc
        raise FeedFetchError("http_error", f"Network error for {url}: {exc.reason}") from exc
    except (socket.timeout, TimeoutError) as exc:
        raise _RetryableTimeout(str(exc) or "timed out") from exc
    except (ConnectionError, OSError) as exc:
        raise _RetryableTimeout(f"connection error: {exc}") from exc
    try:
        status = resp.getcode() or 0
        resp_headers = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}
        try:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except (socket.timeout, TimeoutError) as exc:
            raise _RetryableTimeout("timed out while reading body") from exc
        final_url = resp.geturl() or url
    finally:
        try:
            resp.close()
        except Exception:  # pragma: no cover
            pass
    return status, final_url, resp_headers, raw


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value.strip()))
    except ValueError:
        return None


class HttpClient:
    def __init__(
        self,
        transport: Transport | None = None,
        timeout: float = 15.0,
        max_retries: int = 3,
        backoff_base: float = 0.75,
        max_bytes: int = MAX_RESPONSE_BYTES,
        sleep: Callable[[float], None] = time.sleep,
        headers: Mapping[str, str] | None = None,
        allow_private: bool = False,
    ) -> None:
        self.allow_private = allow_private
        self.transport = transport or default_transport
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.max_bytes = max_bytes
        self.sleep = sleep
        self.headers = dict(DEFAULT_HEADERS)
        if headers:
            self.headers.update(headers)

    def _backoff(self, attempt: int, retry_after: float | None = None) -> None:
        delay = self.backoff_base * (2 ** attempt)
        if retry_after is not None:
            delay = max(delay, min(retry_after, 10.0))
        self.sleep(min(delay, 15.0))

    def _request_once(self, url: str) -> HttpResponse:
        """Single logical request with retries (no redirect handling)."""
        last_error: FeedFetchError | None = None
        for attempt in range(self.max_retries + 1):
            try:
                status, final_url, headers, body = self.transport("GET", url, self.headers, None, self.timeout)
            except _RetryableTimeout as exc:
                last_error = FeedFetchError("timeout", f"Request to {url} timed out: {exc}")
            except (socket.timeout, TimeoutError) as exc:
                last_error = FeedFetchError("timeout", f"Request to {url} timed out: {exc}")
            else:
                headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
                if isinstance(body, str):
                    body = body.encode("utf-8")
                body = body or b""
                if len(body) > self.max_bytes:
                    raise FeedFetchError("payload_too_large", f"Response from {url} exceeds {self.max_bytes} bytes")
                if status in RETRY_STATUSES:
                    category = "rate_limited" if status == 429 else "http_error"
                    last_error = FeedFetchError(category, f"HTTP {status} from {url}", status=status)
                    if attempt < self.max_retries:
                        self._backoff(attempt, _parse_retry_after(headers.get("retry-after")))
                    continue
                body = _decompress(body, headers.get("content-encoding", ""), self.max_bytes)
                return HttpResponse(status=int(status), url=final_url or url, headers=headers, body=body)
            if attempt < self.max_retries:
                self._backoff(attempt)
        assert last_error is not None
        raise last_error

    def get(self, url: str) -> HttpResponse:
        """GET ``url`` following redirects (each hop SSRF-checked). Raises ``FeedFetchError``."""
        try:
            current = validate_public_http_url(url, self.allow_private)
        except InvalidUrlError as exc:
            raise FeedFetchError("invalid_url", str(exc)) from exc
        for _ in range(MAX_REDIRECTS + 1):
            resp = self._request_once(current)
            if resp.status in REDIRECT_STATUSES and resp.headers.get("location"):
                nxt = urljoin(resp.url or current, resp.headers["location"].strip())
                try:
                    current = validate_public_http_url(nxt, self.allow_private)
                except InvalidUrlError as exc:
                    raise FeedFetchError("invalid_url", f"Blocked redirect: {exc}") from exc
                continue
            if resp.status >= 400:
                raise FeedFetchError("http_error", f"HTTP {resp.status} from {current}", status=resp.status)
            if resp.url != current:
                try:
                    validate_public_http_url(resp.url, self.allow_private)
                except InvalidUrlError as exc:
                    raise FeedFetchError("invalid_url", f"Blocked redirect: {exc}") from exc
            return resp
        raise FeedFetchError("http_error", f"Too many redirects starting at {url}")
