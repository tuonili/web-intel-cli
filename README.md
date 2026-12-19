# web-intel-cli

Zero-dependency command-line toolkit for public website intelligence, written in pure
Python standard library (Python 3.9+):

| Command   | What it does |
|-----------|--------------|
| `audit`   | One-shot audit: `tech` + `dns` + `rdap` merged into one record per domain or URL; `--discover` adds AI readiness for a unified B2B + AI-readiness profile |
| `discover` | AI readiness & well-known files: AI-crawler rules in `robots.txt`, `llms.txt` / `llms-full.txt`, `security.txt` (RFC 9116), `ads.txt`, `humans.txt` |
| `tech`    | Technology stack, security-header audit, TLS info, social links and contact emails of a website |
| `rdap`    | RDAP/WHOIS registration data for domains, IPv4/IPv6 addresses, CIDR blocks and ASNs |
| `dns`     | DNS records over DNS-over-HTTPS (A, AAAA, MX, TXT, NS, CNAME) with SPF, DMARC and email-provider detection |
| `sitemap` | URLs from `robots.txt` and XML sitemaps (sitemap indexes, gzip) |
| `rss`     | Items from RSS, Atom and JSON Feed, with feed auto-discovery from HTML pages |
| `meta`    | Structured page metadata (OpenGraph, Twitter Card, JSON-LD, headings, feeds, hreflang) and B2B key-page extraction (pricing, docs, careers, blog, ...) |
| `mcp`     | Zero-dependency MCP (Model Context Protocol) stdio server exposing all of the above as tools (plus `web_intel_profile`) and workflow prompts for AI assistants |

All fetches go through a shared SSRF guard: loopback, private (RFC 1918 / ULA), link-local
(including cloud metadata `169.254.169.254`), CGNAT, multicast and reserved addresses, legacy
numeric IPv4 spellings and local hostnames (`localhost`, `*.local`, `*.internal`, ...) are
refused, including when a redirect points at them. `dns` applies the same rules to its
targets and also rejects IP literals before any DoH request is made. `discover` checks every
target origin before any request and follows redirects itself, re-checking each hop, so a
redirect to a private or metadata address is never requested.

More B2B data tools: <https://tuonili.github.io/b2b-intel/>

## Daily B2B Data Packs & Pro Automation Suite (Base USDC)

If you want ready-to-use daily datasets or the full self-hosted multi-source pipeline suite:

- **Daily B2B Intelligence Packs** (SEC Form D funded startups, US/EU/UK Gov Tenders, Chrome Web Store growth signals): <https://tuonili.github.io/b2b-intel/>
- **Pro B2B Lead Enrichment & Multi-Source Automation Suite ($29 USDC on Base — instant unlock)**: <https://shieldz.cash/unlock/rOb0ryXNbyiJ4EIk_SEX>
  Includes `b2b-intel` daily pipeline + 8 pure-Python scraper engines (ATS Career Jobs across Greenhouse/Lever/Ashby/Workable, SEC EDGAR, SAM.gov, UK/EU Gov Tenders, Chrome Web Store, Currency Rates, Parallel Bulk Downloader) + offline unit test suite.

## Install

Zero-clone, straight from GitHub (no checkout needed):

```bash
uvx --from git+https://github.com/tuonili/web-intel-cli.git web-intel mcp      # run the MCP server
uvx --from git+https://github.com/tuonili/web-intel-cli.git web-intel audit example.com --discover
pipx install git+https://github.com/tuonili/web-intel-cli.git                  # installs `web-intel` and `web-intel-cli`
```

Two console scripts are installed. `web-intel` is the CLI described below and always needs a
subcommand. `web-intel-cli` starts the MCP stdio server when run **without arguments**
(`web-intel-cli` = `web-intel mcp`), which is how MCP registries and launchers start a server by
package name (`uvx --from git+https://github.com/tuonili/web-intel-cli.git web-intel-cli`); with
arguments it behaves exactly like `web-intel` (`web-intel-cli audit example.com`,
`web-intel-cli --version`).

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

Every subcommand takes one or more targets (positional arguments and/or `--targets-file`)
plus these common options:

| Option | Default | Description |
|--------|---------|-------------|
| `--timeout SECS` | `15` | Per-request timeout |
| `--format json\|jsonl\|csv` | `json` | Output format |
| `--out PATH` | stdout | Write the output to a file |
| `--targets-file PATH` | - | Read more targets, one per line (`-` reads stdin) |
| `-v`, `--verbose` | off | Log progress to stderr |

### audit

One record per target that combines `tech`, `dns` and `rdap`. A bare domain is fetched as
`https://<domain>`; an explicit `http://` or `https://` URL is fetched as given. DNS and RDAP
use the host (port and path removed); when RDAP has no entry for a subdomain
(`www.example.com`), the parent domain is tried.

```bash
web-intel audit example.com https://www.python.org/about/ --concurrency 4
web-intel audit --targets-file leads.txt --format csv --out audit.csv
```

Each record has `target`, `url`, `domain`, `status` (`ok`, `partial` or `error`), the `tech`,
`dns` and `rdap` results and an `errors` object keyed by engine (`tech`, `dns`, `rdap`, or
`target` for invalid / blocked targets, which are never fetched). A failing engine never
stops the other engines or the batch. With `--format csv` the sections become dotted columns
(`tech.securityGrade`, `dns.emailProvider`, `rdap.events.expiration`, ...).

#### audit --discover (unified B2B + AI-readiness profile)

`--discover` also runs the [`discover`](#discover) engine for every target and adds its record
as a `discover` section (between `rdap` and `errors`): AI-crawler rules in `robots.txt`,
`llms.txt` / `llms-full.txt`, `security.txt`, `ads.txt`, `humans.txt` and the `aiReadiness`
summary. `status` is then computed across all four engines; a `discover` record with
`status: error` (nothing reachable) or a failing engine is reported in `errors.discover`.
Without `--discover` the record schema is exactly the one above.

```bash
web-intel audit example.com --discover
web-intel audit --targets-file leads.txt --discover --format csv --out profile.csv
```

The MCP tool `web_intel_profile` is the same as `web-intel audit --discover`.

### discover

AI readiness and well-known site files. Each target is reduced to its origin (a bare domain
becomes `https://<domain>`; for a URL only `scheme://host[:port]` is kept) and these files are
fetched from it:

| Path | Record key | Fields |
|------|------------|--------|
| `/robots.txt` | `robots` | `found`, `httpStatus`, `sitemaps` (de-duplicated `Sitemap:` URLs), `aiCrawlers` |
| `/llms.txt`, `/llms-full.txt` | `llms`, `llmsFull` | `found`, `httpStatus`, `bytes`, `title` (first `# ` heading), `summary` (first `> ` blockquote), `sections` (`## ` headings), `linkCount`, `truncated` |
| `/.well-known/security.txt`, then `/security.txt` | `securityTxt` | `found`, `url`, `httpStatus`, `contact`, `expires`, `expired`, `encryption`, `policy`, `canonical`, `acknowledgments`, `preferredLanguages`, `hiring` |
| `/ads.txt`, `/humans.txt` | `adsTxt`, `humansTxt` | `found`, `httpStatus`, `lineCount` (non-empty, non-`#` lines) |

`aiCrawlers` evaluates the `User-agent` groups for `GPTBot`, `ChatGPT-User`, `OAI-SearchBot`,
`ClaudeBot`, `anthropic-ai`, `Google-Extended`, `PerplexityBot`, `CCBot`, `Bytespider` and
`Applebot-Extended`. A crawler's own group wins over `User-agent: *`, and the longest matching
`Allow` / `Disallow` rule for `/` decides (`Allow` wins ties):

- `bots`: `blocked`, `allowed` (named in its own group and not blocked) or `unspecified` per crawler
- `blocked` / `allowed`: the crawlers in each state
- `wildcardDisallowAll`: `User-agent: *` has `Disallow: /` without an overriding `Allow: /`
- `policy`: `block_all` (every listed crawler blocked), `partial_block` (some), `allow` (none
  blocked, at least one explicitly allowed) or `unspecified` (no AI-specific rules or no `robots.txt`)

Every record has `target`, `origin`, `status`, `aiReadiness` (`hasLlmsTxt`, `hasLlmsFullTxt`,
`hasRobotsTxt`, `hasSitemapDirective`, `hasSecurityTxt`, `aiCrawlerPolicy`), the six sections,
`errors` and `checkedAt` (UTC, ISO-8601). HTTP 404/410, and HTML pages served with a 2xx status
for a missing file, are `found: false`; `/security.txt` is only tried when
`/.well-known/security.txt` is not found. `expired` is only present when `Expires` is a valid
ISO-8601 date. Bodies are capped at 256 KiB (`truncated` marks an llms file that hit the cap).
Transport errors and blocked redirects are reported in `errors` keyed by section (`robots`,
`llms`, `securityTxt`, ...) without stopping the other probes; invalid or blocked targets are
reported as `errors.target` and never fetched. `status` is `error` only for those targets or
when no file could be fetched at all.

```bash
web-intel discover example.com https://www.python.org/about/ --concurrency 4
web-intel discover --targets-file domains.txt --format csv --out ai-readiness.csv
web-intel discover example.com --format jsonl | jq -c '{origin, ai: .aiReadiness}'
```

With `--format csv` the sections become dotted columns (`aiReadiness.aiCrawlerPolicy`,
`robots.aiCrawlers.blocked`, `robots.aiCrawlers.bots.GPTBot`, `securityTxt.contact`, ...).

### tech

```bash
web-intel tech https://example.com https://www.python.org --concurrency 8 --timeout 15
```

### rdap

Queries can be domains, URLs (the host is used), IP addresses, CIDR blocks or ASNs.

```bash
web-intel rdap example.com 8.8.8.8 2001:4860:4860::8888 AS15169 --format csv --out rdap.csv
```

### dns

Targets can be domains or URLs (`https://sub.example.com/path` is looked up as
`sub.example.com`). Each domain is resolved through Cloudflare DoH
(`https://cloudflare-dns.com/dns-query`), falling back to Google Public DNS
(`https://dns.google/resolve`) when Cloudflare fails. Besides the raw records, every result
carries `spf`, `dmarc` (from `_dmarc.<domain>`), `hasSpf`, `hasDmarc` and `emailProvider`
(Google Workspace, Microsoft 365, Cloudflare Email Routing, Proton Mail, Zoho Mail,
Fastmail, Mimecast, Proofpoint, inferred from MX and SPF hosts).

```bash
web-intel dns example.com https://www.python.org/about/ --format jsonl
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

### meta

Structured page metadata and B2B key-page extraction: title, description, canonical URL, language,
charset, robots meta, favicon, manifest, OpenGraph, Twitter Card, JSON-LD, headings, word count,
feeds, hreflang alternates, high-signal key pages (pricing, docs, careers, blog, changelog, status,
contact, about, security, privacy, terms), social links and contact emails.

```bash
web-intel meta https://example.com --concurrency 8 --format json
```

### Batch input

`--targets-file` works with every subcommand. Blank lines and lines starting with `#` are
ignored, and targets given both ways are de-duplicated (order preserved).

```bash
web-intel dns --targets-file domains.txt --format jsonl --out dns.jsonl
cut -d, -f1 leads.csv | web-intel rdap --targets-file - --format csv
web-intel tech https://example.com --targets-file more-sites.txt
web-intel discover --targets-file domains.txt --format jsonl --out discover.jsonl
```

## MCP Server (Claude Desktop / Cursor / Cline)

`web-intel mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io/) server over
`stdio`, written in pure Python standard library like the rest of the CLI (zero third-party
dependencies, no `mcp` SDK needed). AI assistants such as Claude Desktop, Cursor, Windsurf,
Cline and Hermes can then call the `web-intel` engines directly.

Add it to your client's MCP config (`claude_desktop_config.json`, `.cursor/mcp.json`, Cline's
`cline_mcp_settings.json`, ...):

```json
{
  "mcpServers": {
    "web-intel": {
      "command": "web-intel",
      "args": ["mcp"]
    }
  }
}
```

With the `web-intel-cli` script no `args` are needed: `"command": "web-intel-cli"` starts the
same stdio server.

Zero-clone with [uv](https://docs.astral.sh/uv/) (nothing to install or check out):

```json
{
  "mcpServers": {
    "web-intel": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/tuonili/web-intel-cli.git", "web-intel", "mcp"]
    }
  }
}
```

Without installing, point `command` at `python3` with `"args": ["-m", "web_intel", "mcp"]` and
`"env": {"PYTHONPATH": "/path/to/web-intel-cli/src"}`.

[`server.json`](server.json) (MCP Registry manifest for `io.github.tuonili/web-intel-cli`) and
[`glama.json`](glama.json) describe the server for MCP registries and directories.

| Tool | Arguments | Same as |
|------|-----------|---------|
| `web_intel_audit` | `targets`, `timeout`, `concurrency` | `web-intel audit` |
| `web_intel_discover` | `targets`, `timeout`, `concurrency` | `web-intel discover` |
| `web_intel_tech` | `targets`, `timeout` | `web-intel tech` |
| `web_intel_rdap` | `targets`, `timeout` | `web-intel rdap` |
| `web_intel_dns` | `targets`, `timeout`, `concurrency` | `web-intel dns` |
| `web_intel_sitemap` | `targets`, `max_results`, `max_depth`, `timeout` | `web-intel sitemap` |
| `web_intel_rss` | `targets`, `max_items`, `timeout` | `web-intel rss` |
| `web_intel_profile` | `targets`, `timeout`, `concurrency` | `web-intel audit --discover` |
| `web_intel_meta` | `targets`, `timeout`, `concurrency` | `web-intel meta` |

`targets` is a required, non-empty array of strings; the other arguments are optional
integers with the CLI defaults. Each call returns the JSON records as text content; invalid
arguments or an unknown tool give `isError: true` instead of crashing the server. The
resource `b2b-intel://catalog` (`text/markdown`) lists the tools and the B2B Public
Intelligence Data Packs (<https://tuonili.github.io/b2b-intel/>,
<https://tuonili.github.io/b2b-intel/llms.txt>).

`web_intel_profile` gives an AI agent the tech stack, security headers, DNS / SPF / DMARC,
RDAP and AI readiness (`robots.txt`, `llms.txt`, `security.txt`) of a company in one tool call.

The server also offers MCP prompts (`prompts/list`, `prompts/get`): deterministic workflow
templates that tell the AI client which tools to call and what to report:

| Prompt | Required argument | Workflow |
|--------|-------------------|----------|
| `company_due_diligence` | `target` (domain or URL) | `web_intel_profile` + the `b2b-intel://catalog` resource |
| `ai_readiness_audit` | `target` (domain or URL) | `web_intel_discover` + `web_intel_sitemap` |
| `email_security_audit` | `domain` (domain name) | `web_intel_dns` + `web_intel_rdap` |

A missing or unknown prompt name, or a missing / non-string / empty required argument, is a
JSON-RPC `-32602` (invalid params) error.

Protocol details: JSON-RPC 2.0, protocol version `2024-11-05`; input may be newline-delimited
JSON or `Content-Length:` framed messages, responses are newline-delimited JSON. stdout
carries only protocol messages; `web-intel mcp -v` logs to stderr. Quick check:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | web-intel mcp
```

## Docker

The [`Dockerfile`](Dockerfile) (used by Glama for MCP introspection) builds a `python:3.12-slim`
image that installs the package with `pip install --no-deps .`, runs as the non-root user `app`
and starts the MCP stdio server via `ENTRYPOINT ["web-intel", "mcp"]`:

```bash
docker build -t web-intel-cli .
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | docker run -i --rm web-intel-cli
```

MCP client config: `"command": "docker", "args": ["run", "-i", "--rm", "web-intel-cli"]`.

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

`--format jsonl` writes one compact JSON object per line, which suits streaming and large
batches (`web-intel dns ... --format jsonl | jq -c 'select(.hasDmarc | not)'`). Example
`dns` line (illustrative, abridged):

```json
{"domain":"example.com","query":"example.com","found":true,"mx":[{"priority":1,"host":"aspmx.l.google.com"}],"spf":"v=spf1 include:_spf.google.com ~all","dmarc":"v=DMARC1; p=reject","emailProvider":"Google Workspace","hasSpf":true,"hasDmarc":true}
```

With `--format csv`, nested objects become dotted columns (`events.registration`), lists of
plain values are joined with `; ` and lists of objects (e.g. `technologies`, `mx`) are
embedded as compact JSON.

A target that fails (DNS error, HTTP error, blocked URL, ...) becomes an error record in the
output, so one bad target never aborts a batch.

Exit codes: `0` success, `1` the output file could not be written, `2` invalid arguments
(including no targets at all).

## Environment

`WEB_INTEL_ALLOW_PRIVATE_NETWORK=1` turns off the private-host checks for local development
(the http/https scheme check still applies, and `dns` still rejects IP literals).

## Development

The test suite is fully offline (fake transports, no network access) and runs in GitHub
Actions on Python 3.9 (Ubuntu 24.04), 3.11, 3.12 and 3.13:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/mcp_smoke.py      # stdio MCP session: initialize, tools/prompts/resources list, ping, clean exit
python3 -m json.tool server.json >/dev/null && python3 -m json.tool glama.json >/dev/null
```

## License

[MIT](LICENSE) © 2026 tuonili
