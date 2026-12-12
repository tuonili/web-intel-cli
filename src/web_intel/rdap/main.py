"""Core RDAP/WHOIS lookup and record normalization."""
from __future__ import annotations

import ipaddress
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from .client import RdapNotFoundError, RdapRequestError, Transport, build_url, fetch_rdap


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _vcard_value(vcard_array: Any, field: str) -> Optional[str]:
    """Extract a single field (e.g. 'fn', 'org', 'email') from an RDAP vCard array.

    vcardArray looks like:
        ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Some Org"], ...]]

    Returns None (never raises) when the array is missing, malformed, or the
    field is redacted/absent -- RDAP responses frequently redact these.
    """
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    entries = vcard_array[1]
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if not isinstance(entry, (list, tuple)) or len(entry) < 4:
            continue
        name = entry[0]
        value = entry[3]
        if name == field:
            if isinstance(value, list):
                flat = [str(v) for v in value if v]
                return ", ".join(flat) if flat else None
            if value:
                return str(value)
    return None


def _find_entity_by_role(entities: Any, role: str) -> Optional[Dict[str, Any]]:
    for entity in _as_list(entities):
        if not isinstance(entity, dict):
            continue
        if role in _as_list(entity.get("roles")):
            return entity
    return None


def extract_registrar(entities: Any) -> Optional[str]:
    entity = _find_entity_by_role(entities, "registrar")
    if not entity:
        return None
    return _vcard_value(entity.get("vcardArray"), "fn")


def extract_registrant_org(entities: Any) -> Optional[str]:
    entity = _find_entity_by_role(entities, "registrant")
    if not entity:
        return None
    return _vcard_value(entity.get("vcardArray"), "org") or _vcard_value(entity.get("vcardArray"), "fn")


def extract_abuse_email(entities: Any) -> Optional[str]:
    """Find an abuse contact email, checking a dedicated 'abuse' entity first,
    then recursing into nested entities (e.g. under registrar), never raising
    when data is redacted or missing."""
    entity = _find_entity_by_role(entities, "abuse")
    if entity:
        email = _vcard_value(entity.get("vcardArray"), "email")
        if email:
            return email
    for entity in _as_list(entities):
        if not isinstance(entity, dict):
            continue
        nested = entity.get("entities")
        if nested:
            email = extract_abuse_email(nested)
            if email:
                return email
    return None


def extract_nameservers(data: Dict[str, Any]) -> List[str]:
    nameservers = []
    for ns in _as_list(data.get("nameservers")):
        if isinstance(ns, dict):
            name = ns.get("ldhName") or ns.get("unicodeName")
            if name:
                nameservers.append(name)
    return nameservers


def extract_events(data: Dict[str, Any]) -> Dict[str, Optional[str]]:
    wanted = {"registration": "registration", "expiration": "expiration", "last changed": "lastChanged"}
    result: Dict[str, Optional[str]] = {"registration": None, "expiration": None, "lastChanged": None}
    for event in _as_list(data.get("events")):
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        out_key = wanted.get(action)
        if out_key:
            result[out_key] = event.get("eventDate")
    return result


def _extract_cidr(data: Dict[str, Any]) -> Optional[str]:
    cidrs = data.get("cidr0_cidrs")
    if isinstance(cidrs, list) and cidrs:
        first = cidrs[0]
        if isinstance(first, dict):
            prefix = first.get("v4prefix") or first.get("v6prefix")
            length = first.get("length")
            if prefix is not None and length is not None:
                return f"{prefix}/{length}"
    start = data.get("startAddress")
    end = data.get("endAddress")
    if start and end:
        return f"{start} - {end}"
    return data.get("handle")


def normalize_record(
    data: Dict[str, Any],
    query: str,
    query_type: str,
    raw_url: str,
    include_raw: bool = False,
) -> Dict[str, Any]:
    entities = data.get("entities")
    secure_dns = data.get("secureDNS") if isinstance(data.get("secureDNS"), dict) else {}

    record: Dict[str, Any] = {
        "query": query,
        "queryType": query_type,
        "found": True,
        "handle": data.get("handle"),
        "ldhName": data.get("ldhName") or data.get("name"),
        "status": _as_list(data.get("status")),
        "registrar": extract_registrar(entities),
        "registrantOrg": extract_registrant_org(entities),
        "abuseEmail": extract_abuse_email(entities),
        "nameservers": extract_nameservers(data),
        "events": extract_events(data),
        "dnssecSigned": bool(secure_dns.get("delegationSigned")) if secure_dns else None,
        "country": data.get("country"),
        "cidr": _extract_cidr(data) if query_type == "ip" else None,
        "rawUrl": raw_url,
    }

    if include_raw:
        record["raw"] = data

    return record


def build_error_record(query: str, query_type: str, raw_url: str, error: str) -> Dict[str, Any]:
    return {"query": query, "queryType": query_type, "found": False, "error": error, "rawUrl": raw_url}


def lookup_one(
    query: str,
    query_type: str,
    transport: Optional[Transport] = None,
    continue_on_error: bool = True,
    include_raw: bool = False,
) -> Dict[str, Any]:
    raw_url = build_url(query, query_type)
    try:
        data = fetch_rdap(query, query_type, transport=transport)
    except RdapNotFoundError:
        if continue_on_error:
            return build_error_record(query, query_type, raw_url, "not_found")
        raise
    except RdapRequestError as exc:
        if continue_on_error:
            return build_error_record(query, query_type, raw_url, str(exc))
        raise
    except ValueError as exc:  # malformed / non-object JSON
        if continue_on_error:
            return build_error_record(query, query_type, raw_url, f"invalid_response: {exc}")
        raise
    return normalize_record(data, query, query_type, raw_url, include_raw=include_raw)


def validate_input(raw_input: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and apply defaults to raw input. Raises ValueError on bad input."""
    if not isinstance(raw_input, dict):
        raise ValueError("Input must be a JSON object")

    domains = raw_input.get("domains", [])
    ips = raw_input.get("ips", [])
    asns = raw_input.get("asns", [])

    for name, value in (("domains", domains), ("ips", ips), ("asns", asns)):
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"'{name}' must be a list of strings")

    if not domains and not ips and not asns:
        raise ValueError("At least one of 'domains', 'ips', or 'asns' must be provided")

    request_delay_ms = raw_input.get("requestDelayMs", 200)
    if not isinstance(request_delay_ms, int) or isinstance(request_delay_ms, bool) or request_delay_ms < 0:
        raise ValueError("'requestDelayMs' must be a non-negative integer")

    continue_on_error = raw_input.get("continueOnError", True)
    if not isinstance(continue_on_error, bool):
        raise ValueError("'continueOnError' must be a boolean")

    include_raw = raw_input.get("includeRaw", False)
    if not isinstance(include_raw, bool):
        raise ValueError("'includeRaw' must be a boolean")

    return {
        "domains": domains,
        "ips": ips,
        "asns": asns,
        "requestDelayMs": request_delay_ms,
        "continueOnError": continue_on_error,
        "includeRaw": include_raw,
    }


def iter_queries(validated_input: Dict[str, Any]) -> Iterable[Tuple[str, str]]:
    for domain in validated_input["domains"]:
        yield domain, "domain"
    for ip in validated_input["ips"]:
        yield ip, "ip"
    for asn in validated_input["asns"]:
        yield asn, "autnum"


def run_lookups(
    validated_input: Dict[str, Any],
    transport: Optional[Transport] = None,
    sleep: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    sleep_fn = sleep or time.sleep
    delay_s = validated_input["requestDelayMs"] / 1000.0
    continue_on_error = validated_input["continueOnError"]
    include_raw = validated_input["includeRaw"]

    results: List[Dict[str, Any]] = []
    queries = list(iter_queries(validated_input))
    for index, (query, query_type) in enumerate(queries):
        record = lookup_one(
            query,
            query_type,
            transport=transport,
            continue_on_error=continue_on_error,
            include_raw=include_raw,
        )
        results.append(record)
        if delay_s > 0 and index < len(queries) - 1:
            sleep_fn(delay_s)
    return results


_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)


def classify_query(text: Any) -> Tuple[str, str]:
    """Classify free-form input as ``(query, "domain" | "ip" | "autnum")``.

    Accepts domains (IDNs are punycoded), URLs (the host is used), IPv4/IPv6 addresses,
    CIDR blocks and ASNs (``AS15169`` or ``15169``). Raises ``ValueError`` otherwise.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty query")
    value = text.strip()
    if "://" in value:
        try:
            value = urlsplit(value).hostname or ""
        except ValueError as exc:
            raise ValueError(f"malformed URL: {text!r}") from exc
    value = value.strip().strip("[]").rstrip(".")
    try:
        return str(ipaddress.ip_address(value)), "ip"
    except ValueError:
        pass
    if "/" in value:
        try:
            return str(ipaddress.ip_network(value, strict=False)), "ip"
        except ValueError as exc:
            raise ValueError(f"not a valid domain, IP, CIDR or ASN: {text!r}") from exc
    match = _ASN_RE.match(value)
    if match:
        return f"AS{int(match.group(1))}", "autnum"
    try:
        domain = value.lower().encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"not a valid domain: {text!r}") from exc
    if not _DOMAIN_RE.match(domain):
        raise ValueError(f"not a valid domain, IP, CIDR or ASN: {text!r}")
    return domain, "domain"
