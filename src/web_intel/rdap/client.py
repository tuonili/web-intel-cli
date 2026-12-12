"""RDAP HTTP client with an injectable transport for offline testing."""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Callable, Optional

RDAP_BASE_URL = "https://rdap.org"
USER_AGENT = "web-intel-cli/0.1 (+https://tuonili.github.io/b2b-intel/)"
ACCEPT_HEADER = "application/rdap+json, application/json"

Transport = Callable[[str], str]


class RdapNotFoundError(Exception):
    """Raised when the RDAP server returns 404 (object not found)."""

    def __init__(self, url: str):
        self.url = url
        super().__init__(f"RDAP object not found: {url}")


class RdapRequestError(Exception):
    """Raised for any other RDAP request failure."""

    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(f"RDAP request failed for {url}: {reason}")


def default_transport(url: str, timeout: float = 30.0) -> str:
    """Perform a real HTTP GET and return the response body as text.

    Redirects (HTTP 301/302) issued by RDAP bootstrap servers to the
    authoritative RIR/registry RDAP server are followed automatically by
    urllib.request.
    """
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": ACCEPT_HEADER,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RdapNotFoundError(url) from exc
        raise RdapRequestError(url, f"HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RdapRequestError(url, str(exc.reason)) from exc
    except (OSError, http.client.HTTPException) as exc:  # timeouts, resets, truncated bodies
        raise RdapRequestError(url, f"{type(exc).__name__}: {exc}") from exc


def build_url(query: str, query_type: str) -> str:
    """Build the RDAP bootstrap URL for a given query and query type."""
    if query_type == "domain":
        return f"{RDAP_BASE_URL}/domain/{query}"
    if query_type == "ip":
        return f"{RDAP_BASE_URL}/ip/{query}"
    if query_type == "autnum":
        asn = query.strip()
        if asn[:2].upper() == "AS":
            asn = asn[2:]
        return f"{RDAP_BASE_URL}/autnum/{asn}"
    raise ValueError(f"Unknown query type: {query_type}")


def fetch_rdap(query: str, query_type: str, transport: Optional[Transport] = None) -> dict:
    """Fetch and parse RDAP JSON for a query using the given transport."""
    transport = transport or default_transport
    url = build_url(query, query_type)
    body = transport(url)
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("RDAP response is not a JSON object")
    return data
