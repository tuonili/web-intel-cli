"""Feed scraping orchestration.

``run_scrape`` is pure stdlib Python with an injectable transport, so it runs offline in tests.
"""

from __future__ import annotations

import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Iterable

from .discovery import OpmlParseError, candidate_feed_urls, discover_feeds_from_html, extract_opml_urls, looks_like_html
from .http_client import FeedFetchError, HttpClient, Transport
from .parser import FeedParseError, parse_feed
from .utils import now_utc_iso, parse_datetime_obj, parse_since, strip_none

logger = logging.getLogger("web_intel.rss")

ALLOW_PRIVATE_ENV = "WEB_INTEL_ALLOW_PRIVATE_NETWORK"
MAX_DISCOVERED_CANDIDATES = 5
DEDUPE_MODES = ("link", "guid", "title", "none")


# ---------------------------------------------------------------------------
# Input normalization
# ---------------------------------------------------------------------------


def _int_opt(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, num))


def _as_str_list(value: Any) -> list[str]:
    """Accept a string (newline separated), list of strings or list of ``{"url": ...}`` objects."""
    if value is None:
        return []
    if isinstance(value, str):
        return [line.strip() for line in value.splitlines() if line.strip()]
    out: list[str] = []
    if isinstance(value, (list, tuple)):
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                out.append(entry.strip())
            elif isinstance(entry, dict) and isinstance(entry.get("url"), str) and entry["url"].strip():
                out.append(entry["url"].strip())
    return out


def normalize_input(raw_input: dict[str, Any] | None) -> dict[str, Any]:
    raw = dict(raw_input or {})
    dedupe = str(raw.get("dedupeBy") or "link").lower()
    return {
        "feedUrls": _as_str_list(raw.get("feedUrls")),
        "opmlUrls": _as_str_list(raw.get("opmlUrls")),
        "opmlXml": raw.get("opmlXml") if isinstance(raw.get("opmlXml"), str) else "",
        "urlField": (raw.get("urlField") or "url").strip() if isinstance(raw.get("urlField"), str) else "url",
        "autoDiscover": bool(raw.get("autoDiscover", True)),
        "since": raw.get("since") if isinstance(raw.get("since"), str) else None,
        "keywords": [k.lower() for k in _as_str_list(raw.get("keywords"))],
        "excludeKeywords": [k.lower() for k in _as_str_list(raw.get("excludeKeywords"))],
        "categoriesFilter": [c.lower() for c in _as_str_list(raw.get("categoriesFilter"))],
        "dedupeBy": dedupe if dedupe in DEDUPE_MODES else "link",
        "includeHtml": bool(raw.get("includeHtml", False)),
        "maxContentChars": _int_opt(raw.get("maxContentChars"), 4000, 100, 50000),
        "maxItemsPerFeed": _int_opt(raw.get("maxItemsPerFeed"), 50, 1, 1000),
        "maxTotalItems": _int_opt(raw.get("maxTotalItems"), 500, 1, 20000),
        "maxConcurrency": _int_opt(raw.get("maxConcurrency"), 8, 1, 20),
        "requestTimeoutSecs": _int_opt(raw.get("requestTimeoutSecs"), 15, 3, 60),
    }


def _normalize_target(url: str) -> str:
    url = url.strip()
    if url.startswith("//"):
        return "https:" + url
    if "://" not in url and "." in url.split("/", 1)[0] and " " not in url:
        return "https://" + url
    return url


def error_record(source_url: str, category: str, message: str) -> dict[str, Any]:
    return strip_none(
        {
            "recordType": "error",
            "sourceUrl": source_url,
            "errorCategory": category,
            "errorMessage": message,
            "scrapedAt": now_utc_iso(),
        }
    )


def _dataset_urls(dataset_items: Iterable[Any] | None, url_field: str) -> list[str]:
    out: list[str] = []
    for item in dataset_items or []:
        if not isinstance(item, dict):
            continue
        out.extend(_as_str_list(item.get(url_field)))
    return out


def collect_targets(
    cfg: dict[str, Any], dataset_items: Iterable[Any] | None, client: HttpClient
) -> tuple[list[str], list[dict[str, Any]]]:
    """Expand feedUrls + dataset + OPML URLs + OPML XML into a deduplicated, ordered target list."""
    errors: list[dict[str, Any]] = []
    raw_targets: list[str] = list(cfg["feedUrls"])
    raw_targets.extend(_dataset_urls(dataset_items, cfg["urlField"]))

    for opml_url in cfg["opmlUrls"]:
        try:
            resp = client.get(_normalize_target(opml_url))
            urls = extract_opml_urls(resp.text)
            if not urls:
                errors.append(error_record(opml_url, "invalid_opml", "OPML file contains no xmlUrl outlines"))
            raw_targets.extend(urls)
        except FeedFetchError as exc:
            errors.append(error_record(opml_url, exc.category, exc.message))
        except OpmlParseError as exc:
            errors.append(error_record(opml_url, "invalid_opml", str(exc)))

    if cfg["opmlXml"].strip():
        try:
            raw_targets.extend(extract_opml_urls(cfg["opmlXml"]))
        except OpmlParseError as exc:
            errors.append(error_record("opmlXml", "invalid_opml", str(exc)))

    seen: set[str] = set()
    targets: list[str] = []
    for url in raw_targets:
        norm = _normalize_target(url)
        key = norm.rstrip("/").lower()
        if norm and key not in seen:
            seen.add(key)
            targets.append(norm)
    return targets, errors


# ---------------------------------------------------------------------------
# Fetch + discover + parse (runs in worker threads)
# ---------------------------------------------------------------------------


def _parse(text: str, url: str, cfg: dict[str, Any]) -> dict[str, Any]:
    return parse_feed(text, url, max_content_chars=cfg["maxContentChars"], include_html=cfg["includeHtml"])


def _try_feed(url: str, client: HttpClient, cfg: dict[str, Any], errors: list[str]) -> dict[str, Any] | None:
    try:
        resp = client.get(url)
        text = resp.text
        if looks_like_html(text):
            errors.append(f"{url}: HTML page, not a feed")
            return None
        return _parse(text, resp.url, cfg)
    except (FeedFetchError, FeedParseError) as exc:
        errors.append(f"{url}: {exc}")
        return None


def _discover(
    target: str, page_url: str, html_text: str, cfg: dict[str, Any], client: HttpClient, probe_client: HttpClient
) -> dict[str, Any]:
    declared = discover_feeds_from_html(html_text, page_url)
    # Prefer main feeds over comment feeds (stable sort keeps page order otherwise).
    declared.sort(key=lambda u: "comment" in u.lower())
    errors: list[str] = []
    for candidate in declared[:MAX_DISCOVERED_CANDIDATES]:
        feed = _try_feed(candidate, client, cfg, errors)
        if feed is not None:
            return {"target": target, "feed": feed, "discoveredFrom": page_url}
    for candidate in candidate_feed_urls(page_url):
        if candidate in declared:
            continue
        feed = _try_feed(candidate, probe_client, cfg, errors)
        if feed is not None:
            return {"target": target, "feed": feed, "discoveredFrom": page_url}
    detail = f" Last error: {errors[-1]}" if errors else ""
    return {
        "target": target,
        "error": ("no_feed_found", f"No RSS/Atom/JSON feed could be discovered at {page_url}.{detail}"),
    }


def process_target(target: str, cfg: dict[str, Any], client: HttpClient, probe_client: HttpClient) -> dict[str, Any]:
    """Fetch one target and return ``{target, feed, discoveredFrom?}`` or ``{target, error: (cat, msg)}``."""
    try:
        resp = client.get(target)
    except FeedFetchError as exc:
        return {"target": target, "error": (exc.category, exc.message)}
    text = resp.text
    if not looks_like_html(text):
        try:
            return {"target": target, "feed": _parse(text, resp.url, cfg)}
        except FeedParseError as exc:
            if not (cfg["autoDiscover"] and "html" in resp.content_type):
                return {"target": target, "error": (exc.category, exc.message)}
    if not cfg["autoDiscover"]:
        return {
            "target": target,
            "error": ("invalid_feed", f"{target} returned an HTML page, not a feed (enable autoDiscover)"),
        }
    return _discover(target, resp.url, text, cfg, client, probe_client)


def _safe_process(target: str, cfg: dict[str, Any], client: HttpClient, probe_client: HttpClient) -> dict[str, Any]:
    try:
        return process_target(target, cfg, client, probe_client)
    except Exception as exc:  # noqa: BLE001 - isolate any unexpected failure to its own feed
        logger.exception("Unexpected error while processing %s", target)
        return {"target": target, "error": ("internal_error", f"{type(exc).__name__}: {exc}")}


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


def _haystack(item: dict[str, Any]) -> str:
    parts = [item.get("title", ""), item.get("summary", ""), item.get("content", "")]
    parts.extend(item.get("categories") or [])
    return "\n".join(str(p) for p in parts if p).lower()


def passes_filters(item: dict[str, Any], cfg: dict[str, Any], since_dt: datetime | None) -> bool:
    if since_dt is not None and item.get("publishedAt"):
        published = parse_datetime_obj(item["publishedAt"])
        if published is not None and published < since_dt:
            return False
    if cfg["keywords"] or cfg["excludeKeywords"]:
        text = _haystack(item)
        if cfg["keywords"] and not any(k in text for k in cfg["keywords"]):
            return False
        if any(k in text for k in cfg["excludeKeywords"]):
            return False
    if cfg["categoriesFilter"]:
        cats = {str(c).strip().lower() for c in item.get("categories") or []}
        if not cats.intersection(cfg["categoriesFilter"]):
            return False
    return True


def dedupe_key(item: dict[str, Any], mode: str) -> str | None:
    if mode == "none":
        return None
    if mode == "guid":
        value = item.get("guid") or item.get("url")
    elif mode == "title":
        value = " ".join(str(item.get("title") or "").lower().split())
    else:
        value = item.get("url") or item.get("guid")
    return f"{mode}:{value}" if value else None


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run_scrape(
    raw_input: dict[str, Any] | None,
    dataset_items: Iterable[Any] | None = None,
    transport: Transport | None = None,
    *,
    now: datetime | None = None,
    sleep: Callable[[float], None] | None = None,
) -> list[dict[str, Any]]:
    """Run the whole scrape and return the list of output records (items + error records).

    Raises ``ValueError`` for an invalid ``since`` value.
    """
    cfg = normalize_input(raw_input)
    since_dt = parse_since(cfg["since"], now=now)
    allow_private = os.environ.get(ALLOW_PRIVATE_ENV, "").strip().lower() in ("1", "true", "yes")
    common = {
        "transport": transport,
        "timeout": float(cfg["requestTimeoutSecs"]),
        "sleep": sleep or time.sleep,
        "allow_private": allow_private,
    }
    client = HttpClient(max_retries=3, **common)
    probe_client = HttpClient(max_retries=0, **common)

    targets, records = collect_targets(cfg, dataset_items, client)
    if not targets:
        logger.warning("No feed or website URLs to scrape (feedUrls, opmlUrls and opmlXml are empty)")
        return records

    logger.info("Scraping %d feed target(s) with concurrency %d", len(targets), cfg["maxConcurrency"])
    workers = max(1, min(cfg["maxConcurrency"], len(targets)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda t: _safe_process(t, cfg, client, probe_client), targets))

    seen: set[str] = set()
    total = 0
    scraped_at = now_utc_iso()
    for result in results:
        target = result["target"]
        if "error" in result:
            category, message = result["error"]
            logger.warning("Feed failed: %s [%s] %s", target, category, message)
            records.append(error_record(target, category, message))
            continue
        feed = result["feed"]
        emitted = 0
        for item in feed["items"]:
            if total >= cfg["maxTotalItems"] or emitted >= cfg["maxItemsPerFeed"]:
                break
            if not passes_filters(item, cfg, since_dt):
                continue
            key = dedupe_key(item, cfg["dedupeBy"])
            if key is not None:
                if key in seen:
                    continue
                seen.add(key)
            record = dict(item)
            record["sourceUrl"] = target
            record["discoveredFrom"] = result.get("discoveredFrom")
            record["scrapedAt"] = scraped_at
            records.append(strip_none(record))
            emitted += 1
            total += 1
        logger.info(
            "%s [%s] %s: %d/%d item(s) kept",
            target,
            feed["format"],
            feed.get("title") or "",
            emitted,
            len(feed["items"]),
        )
    logger.info("Done: %d item(s), %d error record(s)", total, sum(1 for r in records if r["recordType"] == "error"))
    return records
