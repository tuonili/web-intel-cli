"""Orchestration for the sitemap & robots.txt URL extractor.

:func:`run_scrape` is pure stdlib Python: it resolves start URLs, discovers
sitemaps via ``robots.txt``, crawls sitemap indexes breadth-first, filters URLs and
returns clean records. The network layer is an injectable transport.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from .client import HttpClient, SitemapClientError, Transport, validate_http_url
from .parser import (
    normalize_lastmod,
    normalize_url_record,
    parse_date,
    parse_robots_txt,
    parse_sitemap_bytes,
    strip_none,
)

logger = logging.getLogger("web_intel.sitemap")

STATUS_CHECK_WORKERS = 8
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")

#: input key -> (minimum, maximum, default)
INT_LIMITS: Dict[str, Tuple[int, int, int]] = {
    "maxDepth": (1, 6, 3),
    "maxSitemaps": (1, 500, 50),
    "maxResults": (1, 50000, 500),
    "requestTimeoutSecs": (3, 60, 15),
}
BOOL_DEFAULTS: Dict[str, bool] = {"includeRobotsTxt": True, "recursive": True, "checkStatus": False}

Record = Dict[str, Any]


# --------------------------------------------------------------------------- input


@dataclass
class ScrapeConfig:
    start_urls: List[str]
    include_robots_txt: bool = True
    recursive: bool = True
    max_depth: int = 3
    max_sitemaps: int = 50
    max_results: int = 500
    include_patterns: List[re.Pattern] = field(default_factory=list)
    exclude_patterns: List[re.Pattern] = field(default_factory=list)
    modified_after: Optional[date] = None
    check_status: bool = False
    request_timeout_secs: int = 15


def _to_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "y", "on"):
        return True
    if text in ("false", "0", "no", "n", "off", ""):
        return False
    return default


def _to_int(value: Any, minimum: int, maximum: int, default: int) -> int:
    if value is None or isinstance(value, bool) or (isinstance(value, str) and not value.strip()):
        return default
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default
    return max(minimum, min(maximum, number))


def _string_list(value: Any) -> List[str]:
    """Accept a list of strings / ``{"url": ...}`` objects or a newline-separated string."""
    if value is None:
        return []
    if isinstance(value, str):
        items: List[Any] = value.splitlines()
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = [value]
    out: List[str] = []
    for item in items:
        if isinstance(item, dict):
            item = item.get("url") or item.get("value")
        text = str(item).strip() if item is not None else ""
        if text and text not in out:
            out.append(text)
    return out


def _compile_patterns(value: Any, name: str) -> List[re.Pattern]:
    patterns = []
    for text in _string_list(value):
        try:
            patterns.append(re.compile(text, re.IGNORECASE))
        except re.error as exc:
            raise SitemapClientError(f"Invalid regex in {name}: {text!r} ({exc})", kind="invalid_input") from exc
    return patterns


def _normalize_start_url(value: str) -> str:
    text = value.strip()
    if "://" not in text:
        text = "https://" + text.lstrip("/")
    return text


def parse_input(raw_input: Any) -> ScrapeConfig:
    """Validate and normalize input; numbers are clamped to the schema ranges."""
    if raw_input is None:
        raw_input = {}
    if not isinstance(raw_input, dict):
        raise SitemapClientError("Input must be a JSON object", kind="invalid_input")

    start_urls: List[str] = []
    for raw in _string_list(raw_input.get("startUrls")):
        url = _normalize_start_url(raw)
        if url not in start_urls:
            start_urls.append(url)
    if not start_urls:
        raise SitemapClientError("Input 'startUrls' must contain at least one URL", kind="invalid_input")

    modified_after: Optional[date] = None
    raw_date = raw_input.get("modifiedAfter")
    if raw_date is not None and str(raw_date).strip():
        text = str(raw_date).strip()
        modified_after = parse_date(text) if _ISO_DATE_RE.match(text) else None
        if modified_after is None:
            raise SitemapClientError(
                f"'modifiedAfter' must be an ISO date (YYYY-MM-DD), got {text!r}", kind="invalid_input"
            )

    ints = {key: _to_int(raw_input.get(key), *limits) for key, limits in INT_LIMITS.items()}
    flags = {key: _to_bool(raw_input.get(key), default) for key, default in BOOL_DEFAULTS.items()}
    return ScrapeConfig(
        start_urls=start_urls,
        include_robots_txt=flags["includeRobotsTxt"],
        recursive=flags["recursive"],
        max_depth=ints["maxDepth"],
        max_sitemaps=ints["maxSitemaps"],
        max_results=ints["maxResults"],
        include_patterns=_compile_patterns(raw_input.get("includePatterns"), "includePatterns"),
        exclude_patterns=_compile_patterns(raw_input.get("excludePatterns"), "excludePatterns"),
        modified_after=modified_after,
        check_status=flags["checkStatus"],
        request_timeout_secs=ints["requestTimeoutSecs"],
    )


def classify_start_url(url: str) -> str:
    """``robots`` for /robots.txt URLs, ``domain`` for bare origins, otherwise ``sitemap``."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if path.lower().endswith("/robots.txt"):
        return "robots"
    if path == "/" and not parts.query:
        return "domain"
    return "sitemap"


def _origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _looks_like_html(body: bytes) -> bool:
    head = (body or b"")[:1024].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def count_url_records(records: List[Record]) -> int:
    return sum(1 for record in records if record.get("recordType") == "url")


# --------------------------------------------------------------------------- crawl


@dataclass
class _QueueItem:
    url: str
    depth: int
    target: int
    parent: Optional[str] = None
    lastmod: Optional[str] = None


class _Scraper:
    def __init__(self, config: ScrapeConfig, client: HttpClient) -> None:
        self.config = config
        self.client = client
        self.records: List[Record] = []
        self.url_count = 0
        self.fetched = 0
        self.seen_urls: Set[str] = set()
        self.seen_sitemaps: Set[str] = set()
        self.queue: Deque[_QueueItem] = deque()
        self.target_ok: List[bool] = []
        self.top_errors: List[SitemapClientError] = []

    @property
    def full(self) -> bool:
        return self.url_count >= self.config.max_results

    def run(self) -> List[Record]:
        for index, start in enumerate(self.config.start_urls):
            self.target_ok.append(False)
            self._resolve_start(index, start)
        self._crawl()
        if self.config.check_status:
            self._check_statuses()
        logger.info(
            "Done: %d URL record(s), %d sitemap(s) fetched, %d record(s) total",
            self.url_count,
            self.fetched,
            len(self.records),
        )
        if not any(self.target_ok) and self.url_count == 0:
            error = self.top_errors[0] if self.top_errors else SitemapClientError(
                "No start URL produced any result", kind="http_error"
            )
            error.records = list(self.records)  # type: ignore[attr-defined]
            raise error
        return self.records

    # -- start URLs

    def _record_top_error(self, exc: SitemapClientError, depth: Optional[int] = None) -> None:
        self.top_errors.append(exc)
        self.records.append(exc.to_record(depth=depth))

    def _resolve_start(self, index: int, start: str) -> None:
        try:
            url = validate_http_url(start)
        except SitemapClientError as exc:
            logger.warning("Skipping start URL %r: %s", start, exc)
            self._record_top_error(exc)
            return

        kind = classify_start_url(url)
        if kind == "sitemap":
            self._enqueue(url, 1, index)
            return

        sitemaps: Optional[List[str]] = None
        robots_url = url if kind == "robots" else _origin(url) + "/robots.txt"
        if kind == "robots" or self.config.include_robots_txt:
            sitemaps = self._fetch_robots(index, robots_url, explicit=(kind == "robots"))
        if sitemaps:
            for sitemap_url in sitemaps:
                self._enqueue(sitemap_url, 1, index, parent=robots_url)
        else:
            fallback = _origin(url) + "/sitemap.xml"
            logger.info("No Sitemap: entries for %s; trying %s", url, fallback)
            self._enqueue(fallback, 1, index)

    def _fetch_robots(self, index: int, robots_url: str, explicit: bool) -> Optional[List[str]]:
        try:
            result = self.client.fetch(robots_url)
            if "html" in result.headers.get("content-type", "").lower() or _looks_like_html(result.body):
                raise SitemapClientError("robots.txt returned an HTML page", kind="unsupported_format", url=robots_url)
        except SitemapClientError as exc:
            if explicit:
                self._record_top_error(exc)
            logger.warning("robots.txt unavailable at %s (%s: %s)", robots_url, exc.kind, exc)
            return None

        final_url = result.final_url or robots_url
        parsed = parse_robots_txt(result.body.decode("utf-8", errors="replace"), final_url)
        rules = [strip_none(rule) for rule in parsed["rules"]]
        record = {
            "recordType": "robots",
            "url": robots_url,
            "finalUrl": final_url if final_url != robots_url else None,
            "sitemaps": parsed["sitemaps"],
            "sitemapCount": len(parsed["sitemaps"]),
            "rules": rules,
            "ruleCount": len(rules),
        }
        self.records.append(strip_none(record))
        self.target_ok[index] = True
        return parsed["sitemaps"]

    # -- sitemaps

    def _enqueue(
        self, url: str, depth: int, target: int, parent: Optional[str] = None, lastmod: Optional[str] = None
    ) -> bool:
        key = url.split("#", 1)[0]
        if key in self.seen_sitemaps:
            return False
        self.seen_sitemaps.add(key)
        self.queue.append(_QueueItem(key, depth, target, parent, lastmod))
        return True

    def _crawl(self) -> None:
        while self.queue and not self.full:
            if self.fetched >= self.config.max_sitemaps:
                logger.info(
                    "maxSitemaps=%d reached; %d queued sitemap(s) skipped", self.config.max_sitemaps, len(self.queue)
                )
                break
            item = self.queue.popleft()
            self.fetched += 1
            self._process_sitemap(item)
        if self.full:
            logger.info("maxResults=%d reached", self.config.max_results)

    def _process_sitemap(self, item: _QueueItem) -> None:
        try:
            result = self.client.fetch(item.url)
            parsed = parse_sitemap_bytes(result.body, result.final_url or item.url)
        except SitemapClientError as exc:
            if not exc.url:
                exc.url = item.url
            record = exc.to_record(source_sitemap=item.parent, depth=item.depth)
            record["url"] = item.url
            self.records.append(record)
            if item.depth == 1:
                self.top_errors.append(exc)
            logger.warning("Sitemap %s failed (%s): %s", item.url, exc.kind, exc)
            return

        if item.depth == 1:
            self.target_ok[item.target] = True
        urls, children = parsed["urls"], parsed["sitemaps"]
        final_url = result.final_url or item.url
        summary = {
            "recordType": "sitemap",
            "url": item.url,
            "sitemapType": parsed["type"],
            "urlCount": len(urls),
            "childSitemapCount": len(children),
            "lastmod": normalize_lastmod(item.lastmod),
            "sourceSitemap": item.parent,
            "depth": item.depth,
            "finalUrl": final_url if final_url != item.url else None,
        }
        self.records.append(strip_none(summary))

        for entry in urls:
            if self.full:
                break
            self._add_url(entry, item, parsed["type"])

        follow = self.config.recursive and item.depth < self.config.max_depth
        for child in children:
            loc = child.get("loc")
            if not loc:
                continue
            if follow:
                self._enqueue(loc, item.depth + 1, item.target, parent=item.url, lastmod=child.get("lastmod"))
                continue
            key = loc.split("#", 1)[0]
            if key in self.seen_sitemaps:
                continue
            self.seen_sitemaps.add(key)
            unfetched = {
                "recordType": "sitemap",
                "url": key,
                "lastmod": normalize_lastmod(child.get("lastmod")),
                "sourceSitemap": item.url,
                "depth": item.depth + 1,
            }
            self.records.append(strip_none(unfetched))
        if children and not follow:
            logger.info("%d child sitemap(s) of %s listed but not followed", len(children), item.url)

    def _add_url(self, entry: Dict[str, Any], item: _QueueItem, sitemap_type: str) -> None:
        record = normalize_url_record(entry, source_sitemap=item.url, sitemap_type=sitemap_type, depth=item.depth)
        url = record.get("url")
        if not url or url in self.seen_urls:
            return
        self.seen_urls.add(url)
        if not self._passes(record):
            return
        self.records.append(record)
        self.url_count += 1

    def _passes(self, record: Record) -> bool:
        url = record["url"]
        config = self.config
        if config.include_patterns and not any(p.search(url) for p in config.include_patterns):
            return False
        if any(p.search(url) for p in config.exclude_patterns):
            return False
        if config.modified_after is not None:
            modified = parse_date(record.get("lastmod"))
            if modified is None or modified < config.modified_after:
                return False
        return True

    # -- status checks

    def _safe_check(self, url: str) -> Dict[str, Any]:
        try:
            return self.client.check_status(url)
        except Exception as exc:  # never let one URL break the run
            return {"statusError": f"{type(exc).__name__}: {exc}"}

    def _check_statuses(self) -> None:
        targets = [record for record in self.records if record.get("recordType") == "url"]
        if not targets:
            return
        workers = min(STATUS_CHECK_WORKERS, len(targets))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(self._safe_check, [record["url"] for record in targets]))
        for record, result in zip(targets, results):
            record.update(strip_none(result))


def run_scrape(
    raw_input: Any,
    transport: Optional[Transport] = None,
    sleep: Optional[Callable[[float], None]] = None,
) -> List[Record]:
    """Run the whole extraction and return the output records.

    ``transport`` replaces the network layer (see :mod:`web_intel.sitemap.client`); ``sleep`` replaces
    ``time.sleep`` for retry backoff. Per-sitemap failures become ``error`` records.
    Raises :class:`SitemapClientError` for invalid input, or when every start URL failed
    and nothing was extracted (the partial records are attached as ``exc.records``).
    """
    config = parse_input(raw_input)
    client = HttpClient(transport=transport, timeout=config.request_timeout_secs, sleep=sleep)
    return _Scraper(config, client).run()
