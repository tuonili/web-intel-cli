"""DNS-over-HTTPS (DoH, JSON API) client with an injectable transport for offline testing.

A transport is ``transport(url, timeout=...) -> (http_status, body)`` where ``body`` is
``str`` or ``bytes``. Every query goes to the primary endpoint (Cloudflare) first and
falls back to the next endpoint (Google Public DNS) when the request fails, returns a
non-200 status or an unparsable body.
"""
from __future__ import annotations

import http.client
import json
import logging
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlencode, urlsplit

from .. import __version__
from ..netguard import GuardedRedirectHandler

PRIMARY_ENDPOINT = 'https://cloudflare-dns.com/dns-query'
FALLBACK_ENDPOINT = 'https://dns.google/resolve'
DEFAULT_ENDPOINTS: Tuple[str, ...] = (PRIMARY_ENDPOINT, FALLBACK_ENDPOINT)
ACCEPT_HEADER = 'application/dns-json'
USER_AGENT = f'web-intel-cli/{__version__} (+https://tuonili.github.io/b2b-intel/)'
MAX_RESPONSE_BYTES = 1 << 20

Body = Union[str, bytes]
Transport = Callable[..., Tuple[int, Body]]

log = logging.getLogger(__name__)
_OPENER = urllib.request.build_opener(GuardedRedirectHandler)


class DohRequestError(Exception):
    """A single DoH HTTP request failed (network error, timeout, ...)."""

    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(reason)


class DohError(Exception):
    """Every configured DoH endpoint failed for one ``(name, type)`` query."""

    def __init__(self, name: str, rtype: str, reason: str):
        self.name = name
        self.rtype = rtype
        self.reason = reason
        super().__init__(f'DoH lookup {rtype} {name} failed: {reason}')


def build_url(endpoint: str, name: str, rtype: str) -> str:
    """``https://cloudflare-dns.com/dns-query?name=example.com&type=MX``."""
    return f'{endpoint}?{urlencode({"name": name, "type": rtype})}'


def default_transport(url: str, timeout: float = 15.0) -> Tuple[int, bytes]:
    """Real HTTPS GET with ``Accept: application/dns-json``; returns ``(status, body)``."""
    request = urllib.request.Request(url, headers={'Accept': ACCEPT_HEADER, 'User-Agent': USER_AGENT})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return int(response.getcode() or 0), response.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        exc.close()
        return int(exc.code), b''
    except urllib.error.URLError as exc:
        raise DohRequestError(url, str(exc.reason)) from exc
    except (OSError, http.client.HTTPException) as exc:  # timeouts, resets, truncated bodies
        raise DohRequestError(url, f'{type(exc).__name__}: {exc}') from exc


def _label(endpoint: str) -> str:
    return urlsplit(endpoint).hostname or endpoint


def query_doh(name: str, rtype: str, transport: Optional[Transport] = None, timeout: float = 15.0,
              endpoints: Sequence[str] = DEFAULT_ENDPOINTS) -> Dict[str, Any]:
    """Return the DoH JSON answer for ``name`` / ``rtype``, trying each endpoint in order.

    Raises :class:`DohError` when no endpoint produced an HTTP 200 JSON object.
    """
    send = transport or default_transport
    problems: List[str] = []
    for endpoint in endpoints:
        url = build_url(endpoint, name, rtype)
        try:
            status, body = send(url, timeout=timeout)
        except (DohRequestError, OSError, http.client.HTTPException, ValueError) as exc:
            problems.append(f'{_label(endpoint)}: {exc}')
            log.debug('DoH request failed: %s (%s)', url, exc)
            continue
        if int(status) != 200:
            problems.append(f'{_label(endpoint)}: HTTP {status}')
            log.debug('DoH request returned HTTP %s: %s', status, url)
            continue
        if isinstance(body, (bytes, bytearray)):
            body = bytes(body).decode('utf-8', errors='replace')
        try:
            data = json.loads(body)
        except ValueError:
            problems.append(f'{_label(endpoint)}: invalid JSON response')
            continue
        if not isinstance(data, dict):
            problems.append(f'{_label(endpoint)}: response is not a JSON object')
            continue
        return data
    raise DohError(name, rtype, '; '.join(problems) or 'no DoH endpoint configured')
