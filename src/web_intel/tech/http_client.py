"""Pure-stdlib HTTP transport, body decoding, TLS probe and error classification."""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from ..netguard import BlockedURLError, GuardedRedirectHandler, ensure_public_url

MAX_BODY_BYTES = 2_000_000
MAX_DECODED_BYTES = 4_000_000
USER_AGENT = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36')
REQUEST_HEADERS = {
    'User-Agent': USER_AGENT,
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate',
}

# (status, final_url, headers as list of (name, value) pairs, decoded body)
Response = Tuple[int, str, List[Tuple[str, str]], str]

_SSL_CONTEXT: Optional[ssl.SSLContext] = None
_SSL_LOCK = threading.Lock()
_HEADER_CHARSET = re.compile(r'charset=["\']?([A-Za-z0-9_.:-]+)', re.I)
_META_CHARSET = re.compile(rb'<meta[^>]{0,200}?charset=["\']?([A-Za-z0-9_.:-]+)', re.I)


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    with _SSL_LOCK:
        if _SSL_CONTEXT is None:
            _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface 3xx responses as-is instead of following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _decompress(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or '').lower()
    if not raw or not enc or enc == 'identity':
        return raw
    try:
        if 'gzip' in enc:
            return zlib.decompressobj(zlib.MAX_WBITS | 16).decompress(raw, MAX_DECODED_BYTES)
        if 'deflate' in enc:
            try:
                return zlib.decompressobj().decompress(raw, MAX_DECODED_BYTES)
            except zlib.error:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, MAX_DECODED_BYTES)
    except zlib.error:
        return raw
    return raw


def decode_body(raw: bytes, content_type: str = '', content_encoding: str = '') -> str:
    """Decompress (gzip/deflate) and decode bytes using header or <meta> charset."""
    data = _decompress(raw or b'', content_encoding)
    match = _HEADER_CHARSET.search(content_type or '')
    charset = match.group(1) if match else None
    if not charset:
        meta = _META_CHARSET.search(data[:4096])
        charset = meta.group(1).decode('ascii', 'ignore') if meta else 'utf-8'
    try:
        return data.decode(charset, errors='replace')
    except LookupError:
        return data.decode('utf-8', errors='replace')


def default_transport(url: str, timeout: float, follow_redirects: bool = True) -> Response:
    """GET ``url`` with urllib. 4xx/5xx are returned (not raised) so callers can retry."""
    ensure_public_url(url, resolve=True)
    handlers: list = [urllib.request.HTTPSHandler(context=_ssl_context())]
    handlers.append(GuardedRedirectHandler() if follow_redirects else _NoRedirect())
    opener = urllib.request.build_opener(*handlers)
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
    content_type = message.get('Content-Type', '') if message is not None else ''
    encoding = message.get('Content-Encoding', '') if message is not None else ''
    return status, final_url, headers, decode_body(raw, content_type, encoding)


def _dn(entries) -> dict:
    return {key: value for rdn in entries or () for (key, value) in rdn}


def default_tls_probe(host: str, port: int = 443, timeout: float = 10.0) -> dict:
    """Handshake with ``host`` and summarise protocol, cipher and certificate."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with _ssl_context().wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                info = {'valid': True, 'protocol': tls.version(),
                        'cipher': (tls.cipher() or (None,))[0]}
    except ssl.SSLCertVerificationError as err:
        return {'valid': False, 'error': str(getattr(err, 'verify_message', None) or err)[:300]}
    except OSError as err:  # includes ssl.SSLError and socket errors
        return {'error': f'{type(err).__name__}: {err}'[:300]}
    issuer, subject = _dn(cert.get('issuer')), _dn(cert.get('subject'))
    info['issuer'] = issuer.get('organizationName') or issuer.get('commonName')
    info['subject'] = subject.get('commonName')
    info['subjectAltNamesCount'] = sum(1 for kind, _ in cert.get('subjectAltName', ()) if kind == 'DNS')
    for key, field in (('validFrom', 'notBefore'), ('validTo', 'notAfter')):
        if not cert.get(field):
            continue
        try:
            ts = ssl.cert_time_to_seconds(cert[field])
        except ValueError:
            continue
        info[key] = datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        if key == 'validTo':
            info['daysUntilExpiry'] = int((ts - time.time()) // 86400)
    return info


def classify_error(exc: BaseException) -> Tuple[str, bool]:
    """Map an exception to ``(errorCategory, is_transient)``."""
    if isinstance(exc, BlockedURLError):
        return 'blocked_url', False
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        reason = exc.reason
        if isinstance(reason, BaseException):
            return classify_error(reason)
        if 'timed out' in str(reason).lower():
            return 'timeout', True
        return 'connection_error', True
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return 'timeout', True
    if isinstance(exc, socket.gaierror):
        return 'dns_error', False
    if isinstance(exc, (ssl.SSLError, ssl.CertificateError)):
        return 'tls_error', False
    if isinstance(exc, (ConnectionError, http.client.HTTPException)):
        return 'connection_error', True
    if isinstance(exc, OSError):
        return 'connection_error', True
    if isinstance(exc, ValueError):
        return 'invalid_url', False
    return 'unknown', False


def error_message(exc: BaseException) -> str:
    text = str(exc) or type(exc).__name__
    return f'{type(exc).__name__}: {text}'[:500]
