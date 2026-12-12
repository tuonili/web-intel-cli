"""Shared SSRF guard used by every engine.

Blocks loopback, private (RFC 1918 / ULA), link-local (including cloud metadata
``169.254.169.254``), carrier-grade NAT, multicast, reserved and unspecified
addresses, legacy numeric IPv4 spellings (``2130706433``, ``0x7f.1``) and local
hostnames (``localhost``, ``*.local``, ``*.internal`` ...).

Set ``WEB_INTEL_ALLOW_PRIVATE_NETWORK=1`` to disable the host checks for local
development (the http/https scheme check still applies).
"""
from __future__ import annotations

import ipaddress
import os
import socket
import urllib.request
from typing import Optional, Union
from urllib.parse import urlsplit

ALLOW_PRIVATE_ENV = "WEB_INTEL_ALLOW_PRIVATE_NETWORK"
BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "0"})
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")
_NUMERIC_HOST_CHARS = frozenset("0123456789abcdefx.")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

__all__ = [
    "ALLOW_PRIVATE_ENV",
    "BlockedURLError",
    "GuardedRedirectHandler",
    "blocked_host_reason",
    "blocked_url_reason",
    "ensure_public_resolution",
    "ensure_public_url",
    "is_blocked_ip",
    "parse_ip",
    "private_network_allowed",
]


class BlockedURLError(ValueError):
    """Raised when a URL points at a non-public network location."""


def private_network_allowed() -> bool:
    """True when ``WEB_INTEL_ALLOW_PRIVATE_NETWORK`` is set to a truthy value."""
    return os.environ.get(ALLOW_PRIVATE_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def parse_ip(host: str) -> Optional[IPAddress]:
    """Parse ``host`` as an IP literal, including legacy IPv4 forms. Never performs DNS."""
    text = (host or "").strip().strip("[]").split("%", 1)[0]
    if not text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pass
    lowered = text.lower()
    if set(lowered) <= _NUMERIC_HOST_CHARS and any(ch.isdigit() for ch in lowered):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(lowered))
        except (OSError, ValueError):
            return None
    return None


def is_blocked_ip(ip: IPAddress) -> bool:
    """True for any address that is not a globally routable unicast address."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or not ip.is_global
    )


def blocked_host_reason(host: Optional[str]) -> Optional[str]:
    """Return why ``host`` is not allowed, or ``None`` if it looks public (no DNS lookup)."""
    name = (host or "").strip().lower().rstrip(".")
    if not name:
        return "URL has no host"
    if name in BLOCKED_HOSTNAMES or name.endswith(BLOCKED_SUFFIXES):
        return "Local hostnames are not allowed"
    ip = parse_ip(name)
    if ip is not None and is_blocked_ip(ip):
        return "Private, loopback or link-local addresses are not allowed"
    return None


def blocked_url_reason(url: object) -> Optional[str]:
    """Return why ``url`` must not be fetched, or ``None`` when it is a public http(s) URL."""
    try:
        parts = urlsplit(str(url or "").strip())
        host = parts.hostname
    except ValueError:
        return "Malformed URL"
    if parts.scheme.lower() not in ("http", "https"):
        return "Only http(s) URLs are allowed"
    if not host:
        return "URL has no host"
    if private_network_allowed():
        return None
    return blocked_host_reason(host)


def ensure_public_resolution(host: str, port: Optional[int] = None) -> None:
    """Raise :class:`BlockedURLError` if ``host`` resolves to a non-public address.

    DNS failures are ignored here so the real request reports them with its own error.
    """
    if not host or private_network_allowed() or parse_ip(host) is not None:
        return
    try:
        infos = socket.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return
    for info in infos:
        address = str(info[4][0])
        ip = parse_ip(address)
        if ip is not None and is_blocked_ip(ip):
            raise BlockedURLError(f"{host} resolves to a non-public address ({address})")


def ensure_public_url(url: str, *, resolve: bool = False) -> str:
    """Return ``url`` unchanged or raise :class:`BlockedURLError`.

    With ``resolve=True`` the hostname is also resolved and every address checked.
    """
    reason = blocked_url_reason(url)
    if reason:
        raise BlockedURLError(f"{reason}: {url}")
    if resolve:
        parts = urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            port = None
        ensure_public_resolution(parts.hostname or "", port)
    return url


class GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but refuse any hop that targets a non-public host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - urllib API
        ensure_public_url(newurl, resolve=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)
