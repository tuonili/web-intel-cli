"""Command-line interface: ``web-intel tech|rdap|sitemap|rss``.

Each subcommand maps its arguments onto the input dict of one engine, runs it and
writes the resulting records as JSON (default) or flattened CSV to stdout or ``--out``.
Per-target failures are reported as error records, not as a non-zero exit code.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import os
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from . import __version__

Record = Dict[str, Any]
Transports = Mapping[str, Callable[..., Any]]

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2


class CliError(Exception):
    """Invalid input that aborts the command (exit code 2)."""


# --------------------------------------------------------------------------- engines


def run_tech(targets: Sequence[str], timeout: int = 15, concurrency: int = 8,
             transport: Optional[Callable[..., Any]] = None) -> List[Record]:
    """Detect the technology stack, security headers and contacts of each URL."""
    from .tech.main import run_detection

    raw = {
        'urls': list(targets),
        'requestTimeoutSecs': timeout,
        'maxConcurrency': concurrency,
        'maxUrls': max(1, min(len(targets), 5000)),
    }
    return run_detection(raw, transport=transport)


def run_rdap(queries: Sequence[str], timeout: int = 15,
             transport: Optional[Callable[[str], str]] = None,
             sleep: Optional[Callable[[float], None]] = None) -> List[Record]:
    """RDAP lookups; each free-form query is classified as a domain, IP/CIDR or ASN."""
    from .rdap.client import default_transport
    from .rdap.main import classify_query, run_lookups, validate_input

    buckets: Dict[str, List[str]] = {'domain': [], 'ip': [], 'autnum': []}
    invalid: List[Record] = []
    for query in queries:
        try:
            value, kind = classify_query(query)
        except ValueError as exc:
            invalid.append({'query': query, 'queryType': 'unknown', 'found': False,
                            'error': f'invalid_query: {exc}'})
            continue
        if value not in buckets[kind]:
            buckets[kind].append(value)
    if not any(buckets.values()):
        return invalid
    validated = validate_input({'domains': buckets['domain'], 'ips': buckets['ip'],
                                'asns': buckets['autnum']})
    use_transport = transport or (lambda url: default_transport(url, timeout=float(timeout)))
    return run_lookups(validated, transport=use_transport, sleep=sleep) + invalid


def run_sitemap(targets: Sequence[str], max_results: int = 500, max_depth: int = 3, timeout: int = 15,
                transport: Optional[Callable[..., Any]] = None,
                sleep: Optional[Callable[[float], None]] = None) -> List[Record]:
    """Extract URLs from robots.txt and (nested) sitemaps."""
    from .sitemap.client import SitemapClientError
    from .sitemap.main import run_scrape

    raw = {
        'startUrls': list(targets),
        'maxResults': max_results,
        'maxDepth': max_depth,
        'requestTimeoutSecs': timeout,
    }
    try:
        return run_scrape(raw, transport=transport, sleep=sleep)
    except SitemapClientError as exc:
        if exc.kind == 'invalid_input':
            raise CliError(str(exc)) from exc
        # Every start URL failed: report the collected error records instead of crashing.
        records = list(getattr(exc, 'records', None) or [])
        return records or [exc.to_record()]


def run_rss(targets: Sequence[str], max_items: int = 50, timeout: int = 15,
            transport: Optional[Callable[..., Any]] = None,
            sleep: Optional[Callable[[float], None]] = None) -> List[Record]:
    """Scrape RSS / Atom / JSON feeds (HTML pages are auto-discovered)."""
    from .rss.main import run_scrape

    raw = {
        'feedUrls': list(targets),
        'maxItemsPerFeed': max_items,
        'maxTotalItems': max(500, min(20000, max_items * max(1, len(targets)))),
        'requestTimeoutSecs': timeout,
    }
    return run_scrape(raw, transport=transport, sleep=sleep)


def _dispatch(args: argparse.Namespace, transport: Optional[Callable[..., Any]]) -> List[Record]:
    if args.command == 'tech':
        return run_tech(args.targets, timeout=args.timeout, concurrency=args.concurrency, transport=transport)
    if args.command == 'rdap':
        return run_rdap(args.targets, timeout=args.timeout, transport=transport)
    if args.command == 'sitemap':
        return run_sitemap(args.targets, max_results=args.max_results, max_depth=args.max_depth,
                           timeout=args.timeout, transport=transport)
    return run_rss(args.targets, max_items=args.max_items, timeout=args.timeout, transport=transport)


# --------------------------------------------------------------------------- output


def _scalar(value: Any) -> Any:
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (int, float, str)):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(',', ':'))


def flatten_record(record: Mapping[str, Any], prefix: str = '') -> Dict[str, Any]:
    """Flatten one record for CSV.

    Nested objects become dotted columns (``events.registration``), lists of scalars are
    joined with ``"; "`` and lists containing objects are embedded as compact JSON.
    """
    flat: Dict[str, Any] = {}
    for key, value in record.items():
        name = f'{prefix}.{key}' if prefix else str(key)
        if isinstance(value, Mapping):
            if value:
                flat.update(flatten_record(value, name))
            else:
                flat[name] = ''
        elif isinstance(value, (list, tuple)):
            if all(not isinstance(item, (Mapping, list, tuple)) for item in value):
                flat[name] = '; '.join(str(_scalar(item)) for item in value)
            else:
                flat[name] = json.dumps(list(value), ensure_ascii=False, sort_keys=True, default=str,
                                        separators=(',', ':'))
        else:
            flat[name] = _scalar(value)
    return flat


def to_csv(records: Sequence[Any]) -> str:
    rows = [flatten_record(r) if isinstance(r, Mapping) else {'value': _scalar(r)} for r in records]
    columns: List[str] = []
    seen = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                columns.append(key)
    buffer = io.StringIO()
    if columns:
        writer = csv.DictWriter(buffer, fieldnames=columns, restval='', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    return buffer.getvalue()


def to_json(records: Sequence[Any]) -> str:
    return json.dumps(list(records), ensure_ascii=False, indent=2, default=str) + '\n'


def write_output(text: str, out: Optional[str]) -> None:
    """Write to ``out`` (parent folders are created) or to stdout when ``out`` is empty or ``-``."""
    if out and out != '-':
        parent = os.path.dirname(os.path.abspath(os.path.expanduser(out)))
        os.makedirs(parent, exist_ok=True)
        with open(os.path.expanduser(out), 'w', encoding='utf-8', newline='') as handle:
            handle.write(text)
        return
    sys.stdout.write(text)
    sys.stdout.flush()


# --------------------------------------------------------------------------- argparse


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f'expected an integer, got {text!r}') from None
    if value < 1:
        raise argparse.ArgumentTypeError(f'must be >= 1, got {value}')
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='web-intel',
        description='Zero-dependency website intelligence: tech stack, RDAP/WHOIS, sitemaps and feeds.',
        epilog='More tools: https://tuonili.github.io/b2b-intel/',
    )
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--timeout', type=_positive_int, default=15, metavar='SECS',
                        help='per-request timeout in seconds (default: 15)')
    common.add_argument('--format', choices=('json', 'csv'), default='json',
                        help='output format (default: json)')
    common.add_argument('--out', metavar='PATH', default=None,
                        help='write output to PATH instead of stdout')
    common.add_argument('-v', '--verbose', action='store_true', help='log progress to stderr')

    sub = parser.add_subparsers(dest='command', metavar='COMMAND')
    sub.required = True

    tech = sub.add_parser('tech', parents=[common], help='detect technology stack & security headers',
                          description='Detect the technology stack, security headers, social links and '
                                      'contact emails of websites.')
    tech.add_argument('targets', nargs='+', metavar='URL')
    tech.add_argument('--concurrency', type=_positive_int, default=8, metavar='N',
                      help='parallel requests (default: 8, max 32)')

    rdap = sub.add_parser('rdap', parents=[common], help='RDAP/WHOIS lookups for domains, IPs and ASNs',
                          description='RDAP lookups. Queries may be domains, URLs, IPv4/IPv6 addresses, '
                                      'CIDR blocks or ASNs (AS15169).')
    rdap.add_argument('targets', nargs='+', metavar='QUERY')

    sitemap = sub.add_parser('sitemap', parents=[common], help='extract URLs from robots.txt & sitemaps',
                             description='Extract URLs from robots.txt and XML sitemaps (indexes, gzip).')
    sitemap.add_argument('targets', nargs='+', metavar='URL')
    sitemap.add_argument('--max-results', type=_positive_int, default=500, metavar='N',
                         help='maximum URL records (default: 500)')
    sitemap.add_argument('--max-depth', type=_positive_int, default=3, metavar='N',
                         help='maximum sitemap-index nesting depth (default: 3, max 6)')

    rss = sub.add_parser('rss', parents=[common], help='scrape RSS / Atom / JSON feeds',
                         description='Scrape RSS, Atom and JSON feeds; HTML pages are searched for feeds.')
    rss.add_argument('targets', nargs='+', metavar='URL')
    rss.add_argument('--max-items', type=_positive_int, default=50, metavar='N',
                     help='maximum items per feed (default: 50)')
    return parser


def main(argv: Optional[Sequence[str]] = None, *, transports: Optional[Transports] = None) -> int:
    """Entry point of the ``web-intel`` console script; returns the process exit code.

    ``transports`` maps a subcommand name to a fake network transport (used by the tests).
    """
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format='%(levelname)s %(name)s: %(message)s')
    transport = (transports or {}).get(args.command)
    try:
        records = _dispatch(args, transport)
    except (CliError, ValueError) as exc:
        sys.stderr.write(f'web-intel {args.command}: error: {exc}\n')
        return EXIT_USAGE
    text = to_csv(records) if args.format == 'csv' else to_json(records)
    try:
        write_output(text, args.out)
    except OSError as exc:
        sys.stderr.write(f'web-intel: cannot write output: {exc}\n')
        return EXIT_ERROR
    if args.out and args.out != '-':
        sys.stderr.write(f'Wrote {len(records)} record(s) to {args.out}\n')
    return EXIT_OK


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
