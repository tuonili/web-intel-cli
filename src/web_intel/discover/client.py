"""HTTP layer of the ``discover`` engine.

:func:`fetch` checks every URL with the shared SSRF guard
(:func:`web_intel.netguard.blocked_url_reason`) *before* the transport is called and follows
redirects itself, re-checking each hop, so a redirect to a private or cloud-metadata address
is refused without ever being requested. Response bodies are capped at 256 KiB.

A transport is ``transport(url, timeout) -> (status, final_url, headers, text)``. It must not
follow redirects (3xx responses are returned with their ``Location`` header) and raises on
network errors; ``headers`` is a list of ``(name, value)`` pairs or a mapping.
:func:`default_transport` is the urllib implementation.
"""
from __future__ import annotations

import collections
import http.client
import re
import socket
import ssl
import threading
import urllib.error
import urllib.request
from typing import Any, Callable, Optional, Tuple
from urllib.parse import urljoin

from .. import __version__
from ..netguard import BlockedURLError, blocked_url_reason, ensure_public_url

MAX_BODY_BYTES = 256 * 1024
MAX_REDIRECTS = 5
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
USER_AGENT = f'web-intel-cli/{__version__} (+https://tuonili.github.io/b2b-intel/)'
REQUEST_HEADERS = {
    'User-Agent': USER_AGENT,
    'Accept': 'text/plain, text/markdown;q=0.9, */*;q=0.5',
    'Accept-Encoding': 'identity',
}

# (status, final_url, headers, text)
Response = Tuple[int, str, Any, str]
Transport = Callable[[str, float], Response]

# ``truncated`` is True when the body reached the MAX_BODY_BYTES cap.
FetchResult = collections.namedtuple('FetchResult', ['status', 'url', 'headers', 'text', 'truncated', 'redirects'])

_SSL_CONTEXT: Optional[ssl.SSLContext] = None
_SSL_LOCK = threading.Lock()
_HEADER_CHARSET = re.compile(r'charset=["\']?([A-Za-z0-9_.:-]+)', re.I)


class FetchError(Exception):
    """A fetch that failed without a transport exception (e.g. a redirect loop)."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    with _SSL_LOCK:
        if _SSL_CONTEXT is None:
            _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses as-is: :func:`fetch` follows (and re-checks) redirects itself."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - urllib API
        return None


def get_header(headers: Any, name: str) -> str:
    """Case-insensitive header lookup in a mapping or a list of ``(name, value)`` pairs."""
    if not headers:
        return ''
    items = headers.items() if hasattr(headers, 'items') else headers
    wanted = name.lower()
    for item in items:
        try:
            key, value = item
        except (TypeError, ValueError):
            continue
        if str(key).lower() == wanted:
            return str(value)
    return ''


def decode_text(raw: bytes, content_type: str = '') -> str:
    """Decode ``raw`` with the charset of ``content_type`` (UTF-8 by default)."""
    match = _HEADER_CHARSET.search(content_type or '')
    charset = match.group(1) if match else 'utf-8'
    try:
        return raw.decode(charset, errors='replace')
    except LookupError:
        return raw.decode('utf-8', errors='replace')


def cap_text(text: Any) -> Tuple[str, bool]:
    """Return ``(body, truncated)``: the body cut to :data:`MAX_BODY_BYTES` (UTF-8), BOM removed."""
    if text is None:
        return '', False
    if isinstance(text, (bytes, bytearray)):
        data = bytes(text)
    else:
        data = str(text).encode('utf-8', errors='replace')
    truncated = len(data) >= MAX_BODY_BYTES
    if truncated:
        data = data[:MAX_BODY_BYTES]
    body = data.decode('utf-8', errors='ignore' if truncated else 'replace')
    if body.startswith('﻿'):
        body = body[1:]
    return body, truncated


def default_transport(url: str, timeout: float) -> Response:
    """GET ``url`` with urllib without following redirects; 3xx/4xx/5xx are returned, not raised.

    The URL (and every address its host resolves to) is checked by the SSRF guard first; at
    most :data:`MAX_BODY_BYTES` of the body are read.
    """
    ensure_public_url(url, resolve=True)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ssl_context()), _NoRedirect())
    request = urllib.request.Request(url, headers=REQUEST_HEADERS, method='GET')
    try:
        resp = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        resp = err
    try:
        status = int(resp.getcode() or 0)
        final_url = resp.geturl() or url
        message = resp.headers
        headers = list(message.items()) if message is not None else []
        try:
            raw = resp.read(MAX_BODY_BYTES)
        except http.client.IncompleteRead as err:
            raw = err.partial
        except (socket.timeout, TimeoutError):
            raise
        except Exception:  # HTTPError without a body, closed sockets, ...
            raw = b''
    finally:
        try:
            resp.close()
        except Exception:
            pass
    return status, final_url, headers, decode_text(raw or b'', get_header(headers, 'Content-Type'))


def classify_error(exc: BaseException) -> str:
    """Map an exception to a short error category."""
    if isinstance(exc, FetchError):
        return exc.category
    if isinstance(exc, BlockedURLError):
        return 'blocked_url'
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        reason = exc.reason
        if isinstance(reason, BaseException):
            return classify_error(reason)
        return 'timeout' if 'timed out' in str(reason).lower() else 'connection_error'
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return 'timeout'
    if isinstance(exc, socket.gaierror):
        return 'dns_error'
    if isinstance(exc, (ssl.SSLError, ssl.CertificateError)):
        return 'tls_error'
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return 'connection_error'
    if isinstance(exc, ValueError):
        return 'invalid_url'
    return 'error'


def describe_error(exc: BaseException) -> str:
    """``"<category>: <message>"`` for the ``errors`` object of a record."""
    text = str(exc) or type(exc).__name__
    return f'{classify_error(exc)}: {text}'[:300]


def fetch(url: str, transport: Transport, timeout: float, max_redirects: int = MAX_REDIRECTS) -> FetchResult:
    """GET ``url`` through ``transport``, following up to ``max_redirects`` redirects.

    Raises :class:`~web_intel.netguard.BlockedURLError` *before* calling the transport for a
    blocked URL or redirect target (and when the transport reports a blocked final URL),
    :class:`FetchError` for redirect loops, and whatever the transport raises.
    """
    current = url
    redirects = 0
    while True:
        reason = blocked_url_reason(current)
        if reason:
            raise BlockedURLError(f'{reason}: {current}')
        status, final_url, headers, text = transport(current, timeout)
        final_url = str(final_url or current)
        if final_url != current:
            reason = blocked_url_reason(final_url)
            if reason:
                raise BlockedURLError(f'{reason}: {final_url}')
        status = int(status or 0)
        location = get_header(headers, 'Location').strip()
        if status in REDIRECT_STATUSES and location:
            if redirects >= max_redirects:
                raise FetchError('too_many_redirects', f'more than {max_redirects} redirects starting at {url}')
            current = urljoin(final_url, location)
            redirects += 1
            continue
        body, truncated = cap_text(text)
        return FetchResult(status, final_url, headers, body, truncated, redirects)
