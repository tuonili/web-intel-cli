# web-intel-cli

Zero-dependency command-line toolkit for public website intelligence, written in pure
Python standard library (Python 3.9+):

| Command   | What it does |
|-----------|--------------|
| `tech`    | Technology stack, security-header audit, TLS info, social links and contact emails of a website |
| `rdap`    | RDAP/WHOIS registration data for domains, IPv4/IPv6 addresses, CIDR blocks and ASNs |
| `sitemap` | URLs from `robots.txt` and XML sitemaps (sitemap indexes, gzip) |
| `rss`     | Items from RSS, Atom and JSON Feed, with feed auto-discovery from HTML pages |

All fetches go through a shared SSRF guard: loopback, private (RFC 1918 / ULA), link-local
(including cloud metadata `169.254.169.254`), CGNAT, multicast and reserved addresses, legacy
numeric IPv4 spellings and local hostnames (`localhost`, `*.local`, `*.internal`, ...) are
refused, including when a redirect points at them.

More B2B data tools: <https://tuonili.github.io/b2b-intel/>

## Daily B2B Data Packs & Pro Automation Suite (Base USDC)

If you want ready-to-use daily datasets or the full self-hosted multi-source pipeline suite:

- **Daily B2B Intelligence Packs** (SEC Form D funded startups, US/EU/UK Gov Tenders, Chrome Web Store growth signals): <https://tuonili.github.io/b2b-intel/>
- **Pro B2B Lead Enrichment & Multi-Source Automation Suite ($29 USDC on Base — instant unlock)**: <https://shieldz.cash/unlock/rOb0ryXNbyiJ4EIk_SEX>
  Includes `b2b-intel` daily pipeline + 8 pure-Python scraper engines (ATS Career Jobs across Greenhouse/Lever/Ashby/Workable, SEC EDGAR, SAM.gov, UK/EU Gov Tenders, Chrome Web Store, Currency Rates, Parallel Bulk Downloader) + offline unit test suite.

## Install

From a checkout of this repository:

```bash
pip install .          # or: pipx install .
web-intel --help
```

Or run it without installing:

```bash
PYTHONPATH=src python3 -m web_intel --help
```

## Usage

Every subcommand takes one or more targets plus these common options:

| Option | Default | Description |
|--------|---------|-------------|
| `--timeout SECS` | `15` | Per-request timeout |
| `--format json\|csv` | `json` | Output format |
| `--out PATH` | stdout | Write the output to a file |
| `-v`, `--verbose` | off | Log progress to stderr |

### tech

```bash
web-intel tech https://example.com https://www.python.org --concurrency 8 --timeout 15
```

### rdap

Queries can be domains, URLs (the host is used), IP addresses, CIDR blocks or ASNs.

```bash
web-intel rdap example.com 8.8.8.8 2001:4860:4860::8888 AS15169 --format csv --out rdap.csv
```

### sitemap

Targets can be a site origin (its `robots.txt` is used to find the sitemaps), a `robots.txt`
URL or a sitemap URL.

```bash
web-intel sitemap https://example.com --max-results 500 --max-depth 3
```

### rss

Targets can be feed URLs or regular web pages that advertise a feed.

```bash
web-intel rss https://blog.python.org --max-items 20 --format csv --out posts.csv
```

## Output

JSON (default) is an array of records. Example for `web-intel rdap example.com`
(illustrative, abridged):

```json
[
  {
    "query": "example.com",
    "queryType": "domain",
    "found": true,
    "ldhName": "EXAMPLE.COM",
    "status": ["client delete prohibited", "client transfer prohibited", "client update prohibited"],
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "nameservers": ["ELLIOTT.NS.CLOUDFLARE.COM", "HERA.NS.CLOUDFLARE.COM"],
    "events": {
      "registration": "1995-08-14T04:00:00Z",
      "expiration": "2027-08-13T04:00:00Z",
      "lastChanged": "2026-08-14T08:01:43Z"
    },
    "dnssecSigned": true,
    "rawUrl": "https://rdap.org/domain/example.com"
  }
]
```

With `--format csv`, nested objects become dotted columns (`events.registration`), lists of
plain values are joined with `; ` and lists of objects (e.g. `technologies`) are embedded as
compact JSON.

A target that fails (DNS error, HTTP error, blocked URL, ...) becomes an error record in the
output, so one bad target never aborts a batch.

Exit codes: `0` success, `1` the output file could not be written, `2` invalid arguments.

## Environment

`WEB_INTEL_ALLOW_PRIVATE_NETWORK=1` turns off the private-host checks for local development
(the http/https scheme check still applies).

## Development

The test suite is fully offline (fake transports, no network access):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) © 2026 tuonili
