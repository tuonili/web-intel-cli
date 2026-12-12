"""Pure-stdlib HTTP client for the sitemap extractor.

Networking uses ``urllib.request`` and gzip uses ``zlib`` - no third-party packages.
The low-level network call is an injectable *transport* callable, which keeps the
whole pipeline testable offline::

    transport(url, method="GET", timeout=15) -> (status, headers, body_bytes)

A transport returns HTTP error statuses (4xx/5xx) as normal tuples and raises only
for network-level failures. Headers may contain ``x-final-url`` (URL after
redirects); :func:`default_transport` always sets it.
"""

from __future__ import annotations

import http.client
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Optional, Tuple

from ..netguard import blocked_url_reason, ensure_public_url

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; web-intel-cli/0.1; +https://tuonili.github.io/b2b-intel/)"
DEFAULT_ACCEPT = (
    "application/xml,text/xml;q=0.9,application/rss+xml,application/atom+xml,"
    "text/plain;q=0.8,*/*;q=0.5"
)
GZIP_MAGIC = b"\x1f\x8b"
MAX_BODY_BYTES = 100 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_BACKOFF_SECS = 30.0
FINAL_URL_HEADER = "x-final-url"

Headers = Dict[str, str]
Response = Tuple[int, Headers, bytes]
Transport = Callable[..., Response]

ERROR_KINDS = (
    "http_error",
    "rate_limited",
    "timeout",
    "network_error",
    "invalid_url",
    "invalid_gzip",
    "invalid_xml",
    "unsupported_format",
    "invalid_input",
)
RETRYABLE_ERROR_KINDS = frozenset({"timeout", "network_error"})


class SitemapClientError(Exception):
    """A categorized fetch/parse failure. ``kind`` is one of :data:`ERROR_KINDS`."""

    def __init__(
        self,
        message: str,
        kind: str = "http_error",
        url: Optional[str] = None,
        status: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.url = url
        self.status = status

    def __str__(self) -> str:
        return self.message

    def to_record(self, source_sitemap: Optional[str] = None, depth: Optional[int] = None) -> Dict[str, Any]:
        """Dataset record describing this error (``None`` values stripped)."""
        record = {
            "recordType": "error",
            "url": self.url or "",
            "errorKind": self.kind,
            "error": self.message,
            "httpStatus": int(self.status) if self.status is not None else None,
            "sourceSitemap": source_sitemap,
            "depth": int(depth) if depth is not None else None,
        }
        return {k: v for k, v in record.items() if v is not None}


# --------------------------------------------------------------------------- transport


class _MethodPreservingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib turns a redirected HEAD into GET; keep HEAD so status checks stay cheap."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib API
        ensure_public_url(newurl, resolve=True)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and req.get_method() == "HEAD":
            new_req.method = "HEAD"
        return new_req


_OPENER = urllib.request.build_opener(_MethodPreservingRedirectHandler())


def _lower_headers(headers: Any) -> Headers:
    if not headers:
        return {}
    items = headers.items() if hasattr(headers, "items") else headers
    return {str(k).lower(): str(v) for k, v in items}


def _read_limited(resp: Any, url: str) -> bytes:
    data = resp.read(MAX_BODY_BYTES + 1) or b""
    if len(data) > MAX_BODY_BYTES:
        raise SitemapClientError(
            f"Response body exceeds {MAX_BODY_BYTES // (1024 * 1024)} MB", kind="http_error", url=url
        )
    return data


def default_transport(url: str, method: str = "GET", timeout: float = 15) -> Response:
    """Real network transport built on ``urllib.request`` (follows redirects)."""
    ensure_public_url(url, resolve=True)
    method = method.upper()
    request = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": DEFAULT_USER_AGENT, "Accept": DEFAULT_ACCEPT, "Accept-Encoding": "gzip"},
    )
    try:
        with _OPENER.open(request, timeout=timeout) as resp:
            headers = _lower_headers(resp.headers)
            headers[FINAL_URL_HEADER] = resp.geturl() or url
            body = b"" if method == "HEAD" else _read_limited(resp, url)
            return int(resp.getcode() or 0), headers, body
    except urllib.error.HTTPError as exc:
        headers = _lower_headers(exc.headers)
        headers[FINAL_URL_HEADER] = exc.geturl() or url
        body = b""
        if method != "HEAD":
            try:
                body = exc.read(1024 * 1024) or b""
            except Exception:  # pragma: no cover - best effort
                body = b""
        return int(exc.code), headers, body


# --------------------------------------------------------------------------- helpers


def categorize_exception(exc: BaseException) -> str:
    """Map a transport exception to an error ``kind``."""
    if isinstance(exc, SitemapClientError):
        return exc.kind
    if isinstance(exc, urllib.error.HTTPError):
        return "rate_limited" if exc.code == 429 else "http_error"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason).lower():
            return "timeout"
        return "network_error"
    if isinstance(exc, ValueError):
        return "invalid_url"
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return "network_error"
    return "network_error"


def validate_http_url(url: Any) -> str:
    """Return ``url`` if it is an absolute http(s) URL, else raise ``invalid_url``."""
    text = str(url or "").strip()
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise SitemapClientError(f"Malformed URL: {text!r}", kind="invalid_url", url=text) from exc
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise SitemapClientError(f"Not an absolute http(s) URL: {text!r}", kind="invalid_url", url=text)
    reason = blocked_url_reason(text)
    if reason:
        raise SitemapClientError(f"{reason}: {text!r}", kind="invalid_url", url=text)
    return text


def _gunzip(data: bytes, url: str = "") -> bytes:
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = decompressor.decompress(data, MAX_DECOMPRESSED_BYTES)
        if decompressor.unconsumed_tail:
            raise SitemapClientError(
                f"Decompressed sitemap exceeds {MAX_DECOMPRESSED_BYTES // (1024 * 1024)} MB",
                kind="invalid_gzip",
                url=url,
            )
        out += decompressor.flush()
    except zlib.error as exc:
        raise SitemapClientError(f"Invalid gzip data: {exc}", kind="invalid_gzip", url=url) from exc
    if not decompressor.eof:
        raise SitemapClientError("Truncated gzip data", kind="invalid_gzip", url=url)
    return out


def is_gzip_expected(headers: Optional[Headers] = None, url: str = "") -> bool:
    """True when headers (``Content-Encoding``/``Content-Type``) or the URL suggest gzip."""
    headers = headers or {}
    encoding = headers.get("content-encoding", "").lower()
    ctype = headers.get("content-type", "").lower()
    path = urllib.parse.urlsplit(url or "").path.lower()
    return "gzip" in encoding or "gzip" in ctype or path.endswith(".gz")


def decompress_if_gzip(body: bytes, headers: Optional[Headers] = None, url: str = "") -> bytes:
    """Gunzip ``body`` when it is gzip data.

    The ``\\x1f\\x8b`` magic bytes are authoritative: a ``.xml.gz`` file served with
    ``Content-Encoding: gzip`` is double-compressed (handled), while a ``.gz`` URL or a
    gzip header whose body is already plain (decoded by a proxy/transport) is returned
    unchanged instead of failing.
    """
    data = body or b""
    for _ in range(2):  # at most transfer encoding + file compression
        if data[:2] != GZIP_MAGIC:
            break
        data = _gunzip(data, url)
    return data


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _to_status(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# --------------------------------------------------------------------------- client


@dataclass
class FetchResult:
    url: str
    status: int
    headers: Headers
    body: bytes
    final_url: str


class HttpClient:
    """Retrying, gzip-aware HTTP client around an injectable transport."""

    def __init__(
        self,
        transport: Optional[Transport] = None,
        timeout: float = 15.0,
        max_retries: int = 3,
        backoff_base: float = 1.0,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        self.transport = transport or default_transport
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self.sleep = sleep if sleep is not None else time.sleep

    def backoff_delay(self, attempt: int, headers: Optional[Headers] = None) -> float:
        """Exponential backoff (base * 2^attempt), honouring ``Retry-After``; capped."""
        retry_after = _parse_retry_after((headers or {}).get("retry-after"))
        if retry_after is not None:
            return min(retry_after, MAX_BACKOFF_SECS)
        return min(self.backoff_base * (2 ** attempt), MAX_BACKOFF_SECS)

    def request(self, url: str, method: str = "GET", max_retries: Optional[int] = None) -> Response:
        """Send one request, retrying 429/5xx and transient network errors.

        Returns ``(status, lower-cased headers, raw body)`` for non-retryable statuses
        (including 4xx). Raises :class:`SitemapClientError` when retries are exhausted.
        """
        url = validate_http_url(url)
        retries = self.max_retries if max_retries is None else max(0, int(max_retries))
        attempt = 0
        while True:
            try:
                status, headers, body = self.transport(url, method=method, timeout=self.timeout)
            except Exception as exc:
                kind = categorize_exception(exc)
                if kind in RETRYABLE_ERROR_KINDS and attempt < retries:
                    self.sleep(self.backoff_delay(attempt))
                    attempt += 1
                    continue
                if isinstance(exc, SitemapClientError):
                    raise
                raise SitemapClientError(f"{method} {url} failed ({kind}): {exc}", kind=kind, url=url) from exc

            status = _to_status(status)
            headers = _lower_headers(headers)
            if isinstance(body, str):
                body = body.encode("utf-8")
            body = body or b""
            if status == 429 or 500 <= status <= 599:
                if attempt < retries:
                    self.sleep(self.backoff_delay(attempt, headers))
                    attempt += 1
                    continue
                kind = "rate_limited" if status == 429 else "http_error"
                raise SitemapClientError(
                    f"HTTP {status} for {url} after {attempt + 1} attempt(s)", kind=kind, url=url, status=status
                )
            return status, headers, body

    def fetch(self, url: str) -> FetchResult:
        """GET ``url``; raise ``http_error`` for 4xx; transparently gunzip the body."""
        status, headers, body = self.request(url, "GET")
        if status >= 400:
            raise SitemapClientError(f"HTTP {status} for {url}", kind="http_error", url=url, status=status)
        final_url = headers.get(FINAL_URL_HEADER) or url
        if final_url != url:
            reason = blocked_url_reason(final_url)
            if reason:
                raise SitemapClientError(f"Blocked redirect to {final_url!r}: {reason}", kind="invalid_url", url=url)
        body = decompress_if_gzip(body, headers, url)
        return FetchResult(url=url, status=status, headers=headers, body=body, final_url=final_url)

    def check_status(self, url: str) -> Dict[str, Any]:
        """HEAD the URL, falling back to GET when HEAD fails or returns >= 400.

        Returns ``{"httpStatus", "finalUrl"}`` and/or ``{"statusError"}``.
        """
        try:
            status, headers, _ = self.request(url, "HEAD", max_retries=1)
            if 0 < status < 400:
                return {"httpStatus": status, "finalUrl": headers.get(FINAL_URL_HEADER) or url}
        except SitemapClientError as exc:
            if exc.kind == "invalid_url":
                return {"statusError": f"{exc.kind}: {exc}"}
        try:
            status, headers, _ = self.request(url, "GET", max_retries=1)
            return {"httpStatus": status, "finalUrl": headers.get(FINAL_URL_HEADER) or url}
        except SitemapClientError as exc:
            if exc.status:
                return {"httpStatus": int(exc.status), "finalUrl": url, "statusError": exc.kind}
            return {"statusError": f"{exc.kind}: {exc}"}
