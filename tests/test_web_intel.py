"""Offline unit tests for web-intel-cli: the five engines, the CLI and the SSRF guard.

No test touches the network: every engine gets an in-memory fake transport, and the SSRF
tests use a mock transport that must never be called.
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from web_intel import __version__, cli, netguard
from web_intel.dns.client import FALLBACK_ENDPOINT, PRIMARY_ENDPOINT, DohError, build_url, query_doh
from web_intel.dns.main import detect_email_provider, normalize_domain, parse_txt
from web_intel.dns.main import run_lookups as dns_lookups
from web_intel.rdap.client import RdapNotFoundError
from web_intel.rdap.main import classify_query, run_lookups, validate_input
from web_intel.rss.main import normalize_input
from web_intel.rss.main import run_scrape as rss_scrape
from web_intel.sitemap.client import SitemapClientError
from web_intel.sitemap.main import count_url_records, parse_input
from web_intel.sitemap.main import run_scrape as sitemap_scrape
from web_intel.tech.main import build_options, collect_urls, run_detection

SRC_DIR = Path(__file__).resolve().parents[1] / 'src'
PRIVATE_URLS = [
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/admin',
    'http://localhost:8080/',
]


def no_sleep(_seconds):
    return None


def blocked_transport():
    return mock.Mock(side_effect=AssertionError('network transport must not be called'))


def run_cli(argv, transports=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv, transports=transports)
    return code, out.getvalue(), err.getvalue()


class OfflineTestCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(netguard.ALLOW_PRIVATE_ENV, None)


# --------------------------------------------------------------------------- fixtures

TECH_HTML = '''<!doctype html><html><head>
<title>Example Shop</title>
<meta name="description" content="Hand-made widgets">
<meta name="generator" content="WordPress 6.4.2">
<link rel="canonical" href="https://example.com/">
<link rel="stylesheet" href="https://example.com/wp-content/themes/shop/style.css">
<script src="https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
</head><body>
<a href="https://twitter.com/exampleshop">Twitter</a>
<a href="https://www.linkedin.com/company/example-shop">LinkedIn</a>
<a href="mailto:hello@acme-widgets.io">Contact</a>
<a href="mailto:you@example.com">Placeholder</a>
</body></html>'''

TECH_HEADERS = [
    ('Server', 'nginx/1.25.3'),
    ('Content-Type', 'text/html; charset=utf-8'),
    ('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'),
    ('X-Content-Type-Options', 'nosniff'),
]


def tech_transport(calls=None, statuses=None, final_url=None):
    pending = list(statuses or [])

    def transport(url, timeout, follow_redirects):
        if calls is not None:
            calls.append(url)
        status = pending.pop(0) if pending else 200
        return status, final_url or url, list(TECH_HEADERS), TECH_HTML
    return transport


RDAP_DOMAIN = {
    'objectClassName': 'domain',
    'handle': '2336799_DOMAIN_COM-VRSN',
    'ldhName': 'EXAMPLE.COM',
    'status': ['client delete prohibited', 'client transfer prohibited'],
    'entities': [{
        'roles': ['registrar'],
        'vcardArray': ['vcard', [['version', {}, 'text', '4.0'],
                                 ['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]],
        'entities': [{
            'roles': ['abuse'],
            'vcardArray': ['vcard', [['fn', {}, 'text', 'Abuse'], ['email', {}, 'text', 'abuse@iana.org']]],
        }],
    }],
    'nameservers': [{'ldhName': 'A.IANA-SERVERS.NET'}, {'ldhName': 'B.IANA-SERVERS.NET'}],
    'events': [
        {'eventAction': 'registration', 'eventDate': '1995-08-14T04:00:00Z'},
        {'eventAction': 'expiration', 'eventDate': '2027-08-13T04:00:00Z'},
        {'eventAction': 'last changed', 'eventDate': '2026-08-14T07:01:39Z'},
    ],
    'secureDNS': {'delegationSigned': True},
}

RDAP_IP = {
    'objectClassName': 'ip network',
    'handle': 'NET-8-8-8-0-1',
    'name': 'GOGL',
    'startAddress': '8.8.8.0',
    'endAddress': '8.8.8.255',
    'country': 'US',
    'cidr0_cidrs': [{'v4prefix': '8.8.8.0', 'length': 24}],
}


def rdap_transport(calls=None):
    def transport(url):
        if calls is not None:
            calls.append(url)
        if url.endswith('/domain/example.com'):
            return json.dumps(RDAP_DOMAIN)
        if url.endswith('/ip/8.8.8.8'):
            return json.dumps(RDAP_IP)
        raise RdapNotFoundError(url)
    return transport


ROBOTS_TXT = 'User-agent: *\nDisallow: /private/\nSitemap: https://example.com/sitemap_index.xml\n'
SITEMAP_INDEX = '''<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-posts.xml</loc><lastmod>2026-12-01</lastmod></sitemap>
</sitemapindex>'''
SITEMAP_POSTS = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/posts/1</loc><lastmod>2026-11-01</lastmod></url>
  <url><loc>https://example.com/posts/2</loc><lastmod>2026-11-15</lastmod></url>
  <url><loc>https://example.com/posts/3</loc></url>
</urlset>'''
SITEMAP_PAGES = {
    'https://example.com/robots.txt': ('text/plain', ROBOTS_TXT),
    'https://example.com/sitemap_index.xml': ('application/xml', SITEMAP_INDEX),
    'https://example.com/sitemap-posts.xml': ('application/xml', SITEMAP_POSTS),
}
POST_URLS = {'https://example.com/posts/1', 'https://example.com/posts/2', 'https://example.com/posts/3'}


def sitemap_transport(calls=None):
    def transport(url, method='GET', timeout=15):
        if calls is not None:
            calls.append((method, url))
        if url in SITEMAP_PAGES:
            content_type, body = SITEMAP_PAGES[url]
            return 200, {'content-type': content_type}, body.encode('utf-8')
        return 404, {'content-type': 'text/html'}, b'<html>not found</html>'
    return transport


def url_records(records):
    return [r for r in records if r.get('recordType') == 'url']


RSS_FEED = '''<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>Example Blog</title><link>https://example.com/</link><description>News</description>
<item><title>First post</title><link>https://example.com/posts/1</link><guid>post-1</guid>
<pubDate>Mon, 07 Dec 2026 10:00:00 GMT</pubDate><category>news</category>
<description>Hello &lt;b&gt;world&lt;/b&gt;</description></item>
<item><title>Second post</title><link>https://example.com/posts/2</link><guid>post-2</guid>
<pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate><category>release</category>
<description>Version 2 is out</description></item>
</channel></rss>'''
BLOG_HTML = '''<!doctype html><html><head><title>Example Blog</title>
<link rel="alternate" type="application/rss+xml" title="Feed" href="/feed.xml">
</head><body><h1>Example Blog</h1></body></html>'''
RSS_PAGES = {
    'https://example.com/feed.xml': (200, {'Content-Type': 'application/rss+xml; charset=utf-8'}, RSS_FEED),
    'https://example.com/': (200, {'Content-Type': 'text/html; charset=utf-8'}, BLOG_HTML),
}


def rss_transport(pages=None, calls=None):
    pages = RSS_PAGES if pages is None else pages

    def transport(method, url, headers, body, timeout):
        if calls is not None:
            calls.append(url)
        status, resp_headers, text = pages.get(url, (404, {'Content-Type': 'text/html'}, '<html>not found</html>'))
        return status, url, dict(resp_headers), text.encode('utf-8')
    return transport


def items_of(records):
    return [r for r in records if r.get('recordType') != 'error']


# --------------------------------------------------------------------------- tech


class TechEngineTests(OfflineTestCase):
    def test_build_options_defaults_and_bounds(self):
        options = build_options({})
        self.assertEqual(options['maxConcurrency'], 8)
        self.assertEqual(options['requestTimeoutSecs'], 15)
        clamped = build_options({'maxConcurrency': 999, 'requestTimeoutSecs': 1})
        self.assertEqual(clamped['maxConcurrency'], 32)
        self.assertEqual(clamped['requestTimeoutSecs'], 3)

    def test_collect_urls_accepts_strings_and_dedupes(self):
        urls = collect_urls({'urls': 'https://a.example.com/\nhttps://a.example.com/, https://b.example.com/'})
        self.assertEqual(len(urls), 2)

    def test_detects_stack_offline(self):
        calls = []
        [record] = run_detection({'urls': ['https://example.com/']}, transport=tech_transport(calls),
                                 sleep=no_sleep)
        self.assertEqual(len(calls), 1)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['httpStatus'], 200)
        self.assertEqual(record['title'], 'Example Shop')
        self.assertIn('hello@acme-widgets.io', record['emails'])
        self.assertNotIn('you@example.com', record['emails'])  # placeholder domains are filtered
        names = {tech['name'].lower() for tech in record['technologies']}
        self.assertIn('nginx', names)
        self.assertIn('wordpress', names)
        self.assertIn('securityScore', record)
        self.assertNotIn('tls', record)  # no TLS probe with an injected transport

    def test_retries_transient_status(self):
        [record] = run_detection({'urls': ['https://example.com/']},
                                 transport=tech_transport(statuses=[503, 200]), sleep=no_sleep)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['attempts'], 2)

    def test_blocks_private_targets_without_network(self):
        transport = blocked_transport()
        records = run_detection({'urls': PRIVATE_URLS}, transport=transport, sleep=no_sleep)
        self.assertEqual(len(records), len(PRIVATE_URLS))
        for record in records:
            self.assertEqual(record['status'], 'error')
            self.assertEqual(record['errorCategory'], 'blocked_url')
        transport.assert_not_called()

    def test_blocks_redirect_to_private_host(self):
        [record] = run_detection({'urls': ['https://example.com/']},
                                 transport=tech_transport(final_url='http://10.0.0.1/'), sleep=no_sleep)
        self.assertEqual(record['status'], 'error')
        self.assertEqual(record['errorCategory'], 'blocked_url')


# --------------------------------------------------------------------------- rdap


class RdapEngineTests(OfflineTestCase):
    def test_classify_query(self):
        self.assertEqual(classify_query('Example.COM'), ('example.com', 'domain'))
        self.assertEqual(classify_query('https://www.example.com/path?q=1'), ('www.example.com', 'domain'))
        self.assertEqual(classify_query('8.8.8.8'), ('8.8.8.8', 'ip'))
        self.assertEqual(classify_query('192.0.2.0/24'), ('192.0.2.0/24', 'ip'))
        self.assertEqual(classify_query('as15169'), ('AS15169', 'autnum'))
        with self.assertRaises(ValueError):
            classify_query('not a domain!!')

    def test_validate_input(self):
        self.assertEqual(validate_input({'domains': ['example.com']})['requestDelayMs'], 200)
        with self.assertRaises(ValueError):
            validate_input({})
        with self.assertRaises(ValueError):
            validate_input({'domains': 'example.com'})

    def test_lookups_normalize_records(self):
        calls = []
        validated = validate_input({'domains': ['example.com', 'missing-domain.com'], 'ips': ['8.8.8.8'],
                                    'requestDelayMs': 0})
        domain, missing, ip = run_lookups(validated, transport=rdap_transport(calls))
        self.assertEqual(calls[0], 'https://rdap.org/domain/example.com')
        self.assertTrue(domain['found'])
        self.assertEqual(domain['registrar'], 'RESERVED-Internet Assigned Numbers Authority')
        self.assertEqual(domain['abuseEmail'], 'abuse@iana.org')
        self.assertEqual(domain['nameservers'], ['A.IANA-SERVERS.NET', 'B.IANA-SERVERS.NET'])
        self.assertEqual(domain['events']['registration'], '1995-08-14T04:00:00Z')
        self.assertTrue(domain['dnssecSigned'])
        self.assertFalse(missing['found'])
        self.assertEqual(missing['error'], 'not_found')
        self.assertEqual(ip['cidr'], '8.8.8.0/24')
        self.assertEqual(ip['country'], 'US')


# --------------------------------------------------------------------------- sitemap


class SitemapEngineTests(OfflineTestCase):
    def test_parse_input_defaults_and_bounds(self):
        config = parse_input({'startUrls': 'example.com'})
        self.assertEqual(config.start_urls, ['https://example.com'])
        self.assertEqual(config.max_results, 500)
        self.assertEqual(config.max_depth, 3)
        self.assertEqual(parse_input({'startUrls': ['https://e.com'], 'maxResults': 10 ** 9}).max_results, 50000)
        with self.assertRaises(SitemapClientError):
            parse_input({})

    def test_discovers_sitemaps_via_robots_txt(self):
        records = sitemap_scrape({'startUrls': ['https://example.com']}, transport=sitemap_transport(),
                                 sleep=no_sleep)
        self.assertEqual(count_url_records(records), 3)
        self.assertEqual({r['url'] for r in url_records(records)}, POST_URLS)

    def test_max_results_caps_urls(self):
        records = sitemap_scrape({'startUrls': ['https://example.com/sitemap_index.xml'], 'maxResults': 2},
                                 transport=sitemap_transport(), sleep=no_sleep)
        self.assertEqual(count_url_records(records), 2)

    def test_blocks_private_start_urls(self):
        transport = blocked_transport()
        with self.assertRaises(SitemapClientError) as ctx:
            sitemap_scrape({'startUrls': PRIVATE_URLS}, transport=transport, sleep=no_sleep)
        records = ctx.exception.records
        self.assertEqual(len(records), len(PRIVATE_URLS))
        self.assertTrue(all(r.get('recordType') == 'error' for r in records))
        transport.assert_not_called()


# --------------------------------------------------------------------------- rss


class RssEngineTests(OfflineTestCase):
    def test_normalize_input_defaults(self):
        cfg = normalize_input({'feedUrls': 'https://a.example/feed\nhttps://b.example/feed'})
        self.assertEqual(cfg['feedUrls'], ['https://a.example/feed', 'https://b.example/feed'])
        self.assertEqual(cfg['maxItemsPerFeed'], 50)
        self.assertEqual(cfg['dedupeBy'], 'link')
        self.assertEqual(normalize_input({'maxItemsPerFeed': 0})['maxItemsPerFeed'], 1)

    def test_parses_feed_items(self):
        records = rss_scrape({'feedUrls': ['https://example.com/feed.xml']}, transport=rss_transport(),
                             sleep=no_sleep)
        items = items_of(records)
        self.assertEqual([i['title'] for i in items], ['First post', 'Second post'])
        self.assertEqual(items[0]['url'], 'https://example.com/posts/1')
        self.assertEqual(items[0]['sourceUrl'], 'https://example.com/feed.xml')

    def test_max_items_per_feed(self):
        records = rss_scrape({'feedUrls': ['https://example.com/feed.xml'], 'maxItemsPerFeed': 1},
                             transport=rss_transport(), sleep=no_sleep)
        self.assertEqual(len(items_of(records)), 1)

    def test_auto_discovers_feed_from_html(self):
        records = rss_scrape({'feedUrls': ['https://example.com/']}, transport=rss_transport(), sleep=no_sleep)
        items = items_of(records)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]['discoveredFrom'], 'https://example.com/')

    def test_blocks_private_feed_urls(self):
        transport = blocked_transport()
        records = rss_scrape({'feedUrls': PRIVATE_URLS}, transport=transport, sleep=no_sleep)
        self.assertEqual(len(records), len(PRIVATE_URLS))
        self.assertEqual({r['errorCategory'] for r in records}, {'invalid_url'})
        transport.assert_not_called()

    def test_blocks_redirect_to_private_host(self):
        pages = {'https://example.com/feed.xml': (301, {'Location': 'http://127.0.0.1/feed.xml'}, '')}
        [record] = rss_scrape({'feedUrls': ['https://example.com/feed.xml']}, transport=rss_transport(pages),
                              sleep=no_sleep)
        self.assertEqual(record['recordType'], 'error')
        self.assertEqual(record['errorCategory'], 'invalid_url')
        self.assertIn('Blocked redirect', record['errorMessage'])


# --------------------------------------------------------------------------- netguard


class NetguardTests(OfflineTestCase):
    def test_blocks_private_and_local_hosts(self):
        extra = ['http://[::1]/', 'http://2130706433/', 'http://0x7f.1/', 'http://printer.local/',
                 'http://100.64.0.1/', 'http://metadata.google.internal/']
        for url in PRIVATE_URLS + extra:
            with self.subTest(url=url):
                self.assertIsNotNone(netguard.blocked_url_reason(url))
                with self.assertRaises(netguard.BlockedURLError):
                    netguard.ensure_public_url(url)

    def test_rejects_non_http_schemes(self):
        for url in ('file:///etc/passwd', 'ftp://example.com/', 'gopher://example.com/'):
            with self.subTest(url=url):
                self.assertIsNotNone(netguard.blocked_url_reason(url))

    def test_allows_public_hosts(self):
        for url in ('https://example.com/', 'https://93.184.215.14/', 'http://8.8.8.8/'):
            with self.subTest(url=url):
                self.assertIsNone(netguard.blocked_url_reason(url))

    def test_env_override_allows_private_hosts_only(self):
        with mock.patch.dict(os.environ, {netguard.ALLOW_PRIVATE_ENV: '1'}):
            self.assertIsNone(netguard.blocked_url_reason('http://127.0.0.1/'))
            self.assertIsNotNone(netguard.blocked_url_reason('file:///etc/passwd'))

    def test_redirect_handler_refuses_private_target(self):
        handler = netguard.GuardedRedirectHandler()
        request = urllib.request.Request('https://example.com/')
        with self.assertRaises(netguard.BlockedURLError):
            handler.redirect_request(request, None, 302, 'Found', {}, 'http://169.254.169.254/latest/meta-data/')


# --------------------------------------------------------------------------- cli


class CliTests(OfflineTestCase):
    def test_rss_json_to_stdout(self):
        code, out, _ = run_cli(['rss', 'https://example.com/feed.xml'], {'rss': rss_transport()})
        self.assertEqual(code, 0)
        self.assertEqual([r['title'] for r in json.loads(out)], ['First post', 'Second post'])

    def test_rss_max_items(self):
        code, out, _ = run_cli(['rss', 'https://example.com/feed.xml', '--max-items', '1'],
                               {'rss': rss_transport()})
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 1)

    def test_rdap_csv_flattens_nested_values(self):
        code, out, _ = run_cli(['rdap', 'example.com', '8.8.8.8', 'not a domain!!', '--format', 'csv'],
                               {'rdap': rdap_transport()})
        self.assertEqual(code, 0)
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(len(rows), 3)
        by_query = {row['query']: row for row in rows}
        domain = by_query['example.com']
        self.assertEqual(domain['found'], 'true')
        self.assertEqual(domain['nameservers'], 'A.IANA-SERVERS.NET; B.IANA-SERVERS.NET')
        self.assertEqual(domain['events.registration'], '1995-08-14T04:00:00Z')
        self.assertEqual(by_query['8.8.8.8']['cidr'], '8.8.8.0/24')
        self.assertEqual(by_query['not a domain!!']['found'], 'false')
        self.assertTrue(by_query['not a domain!!']['error'].startswith('invalid_query'))

    def test_sitemap_json_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'nested', 'urls.json')
            code, out, err = run_cli(['sitemap', 'https://example.com', '--max-results', '2', '--out', path],
                                     {'sitemap': sitemap_transport()})
            self.assertEqual(code, 0)
            self.assertEqual(out, '')
            self.assertIn('Wrote', err)
            with open(path, encoding='utf-8') as handle:
                records = json.load(handle)
        self.assertEqual(count_url_records(records), 2)

    def test_tech_csv_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'tech.csv')
            code, out, _ = run_cli(['tech', 'https://example.com/', '--format', 'csv', '--out', path],
                                   {'tech': tech_transport()})
            self.assertEqual(code, 0)
            self.assertEqual(out, '')
            with open(path, encoding='utf-8', newline='') as handle:
                rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['status'], 'ok')
        self.assertEqual(rows[0]['title'], 'Example Shop')
        self.assertIsInstance(json.loads(rows[0]['technologies']), list)

    def test_tech_blocks_private_targets(self):
        transport = blocked_transport()
        code, out, _ = run_cli(['tech'] + PRIVATE_URLS, {'tech': transport})
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual(len(records), len(PRIVATE_URLS))
        self.assertEqual({r['errorCategory'] for r in records}, {'blocked_url'})
        transport.assert_not_called()

    def test_sitemap_blocked_start_url_reports_error_records(self):
        transport = blocked_transport()
        code, out, _ = run_cli(['sitemap', 'http://169.254.169.254/latest/meta-data/'], {'sitemap': transport})
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertTrue(records)
        self.assertTrue(all(r.get('recordType') == 'error' for r in records))
        transport.assert_not_called()

    def test_flatten_record(self):
        flat = cli.flatten_record({'a': {'b': 1, 'c': {'d': None}}, 'tags': ['x', 'y'], 'items': [{'n': 1}],
                                   'ok': True, 'empty': {}})
        self.assertEqual(flat, {'a.b': 1, 'a.c.d': '', 'tags': 'x; y', 'items': '[{"n":1}]',
                                'ok': 'true', 'empty': ''})

    def test_usage_errors_exit_2(self):
        for argv in ([], ['tech'], ['tech', 'https://example.com', '--format', 'xml'],
                     ['rss', 'https://example.com', '--max-items', '0']):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as ctx:
                run_cli(argv)
            self.assertEqual(ctx.exception.code, 2)

    def test_module_entry_point_version(self):
        env = dict(os.environ, PYTHONPATH=str(SRC_DIR))
        proc = subprocess.run([sys.executable, '-m', 'web_intel', '--version'], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(__version__, proc.stdout)


# --------------------------------------------------------------------------- dns

DOH_ZONE = {
    ('example.com', 'A'): [(1, '93.184.215.14')],
    ('example.com', 'AAAA'): [(28, '2606:2800:21f:cb07:6820:80da:af6b:8b2c')],
    ('example.com', 'MX'): [(15, '10 alt1.aspmx.l.google.com.'), (15, '1 aspmx.l.google.com.')],
    ('example.com', 'TXT'): [(16, '"google-site-verification=abc123"'),
                             (16, '"v=spf1 include:_spf.google.com ~all"')],
    ('example.com', 'NS'): [(2, 'A.IANA-SERVERS.NET.'), (2, 'b.iana-servers.net.')],
    ('_dmarc.example.com', 'TXT'): [(16, '"v=DMARC1; p=reject; " "rua=mailto:dmarc@example.com"')],
    ('www.example.com', 'A'): [(5, 'example.com.'), (1, '93.184.215.14')],
    ('www.example.com', 'CNAME'): [(5, 'example.com.')],
    ('contoso.com', 'MX'): [(15, '0 contoso-com.mail.protection.outlook.com.')],
    ('contoso.com', 'TXT'): [(16, '"v=spf1 include:spf.protection.outlook.com -all"')],
    ('proton-user.com', 'MX'): [(15, '20 mailsec.protonmail.ch.'), (15, '10 mail.protonmail.ch.')],
    ('cf-user.com', 'MX'): [(15, '86 route3.mx.cloudflare.net.'), (15, '12 route1.mx.cloudflare.net.')],
}


def doh_transport(zone=None, calls=None, primary=None):
    """Fake DoH JSON API; ``primary`` makes cloudflare-dns.com fail (HTTP status or exception)."""
    zone = DOH_ZONE if zone is None else zone
    known = {name for name, _rtype in zone}

    def transport(url, timeout=15):
        if calls is not None:
            calls.append(url)
        parts = urlsplit(url)
        if primary is not None and parts.hostname == 'cloudflare-dns.com':
            if isinstance(primary, BaseException):
                raise primary
            return primary, 'service unavailable'
        params = parse_qs(parts.query)
        name, rtype = params['name'][0], params['type'][0]
        answers = [{'name': name + '.', 'type': code, 'TTL': 300, 'data': data}
                   for code, data in zone.get((name, rtype), [])]
        return 200, json.dumps({'Status': 0 if name in known else 3, 'Answer': answers})
    return transport


def failing_doh_transport(calls):
    def transport(url, timeout=15):
        calls.append(url)
        raise OSError('network unreachable')
    return transport


class DnsEngineTests(OfflineTestCase):
    def test_normalize_domain_accepts_domains_and_urls(self):
        cases = {
            'https://Sub.Example.com:8443/path?q=1#frag': 'sub.example.com',
            'example.com.': 'example.com',
            'EXAMPLE.com/about': 'example.com',
            'http://user@www.example.com./': 'www.example.com',
            'bücher.de': 'xn--bcher-kva.de',
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(normalize_domain(text), expected)
        for bad in ('', '   ', 'not a domain!!', 'https:///no-host', '-bad-.com', 'a..b.com'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_domain(bad)

    def test_build_url_matches_doh_json_api(self):
        self.assertEqual(build_url(PRIMARY_ENDPOINT, 'example.com', 'MX'),
                         'https://cloudflare-dns.com/dns-query?name=example.com&type=MX')
        self.assertEqual(build_url(FALLBACK_ENDPOINT, '_dmarc.example.com', 'TXT'),
                         'https://dns.google/resolve?name=_dmarc.example.com&type=TXT')

    def test_lookup_extracts_records_spf_dmarc_and_provider(self):
        calls = []
        [record] = dns_lookups(['https://example.com/about'], transport=doh_transport(calls=calls))
        self.assertEqual(record['query'], 'https://example.com/about')
        self.assertEqual(record['domain'], 'example.com')
        self.assertTrue(record['found'])
        self.assertEqual(record['status'], 'NOERROR')
        self.assertEqual(record['a'], ['93.184.215.14'])
        self.assertEqual(record['aaaa'], ['2606:2800:21f:cb07:6820:80da:af6b:8b2c'])
        self.assertEqual(record['cname'], [])
        self.assertEqual(record['ns'], ['a.iana-servers.net', 'b.iana-servers.net'])
        self.assertEqual(record['mx'], [{'priority': 1, 'host': 'aspmx.l.google.com'},
                                        {'priority': 10, 'host': 'alt1.aspmx.l.google.com'}])
        self.assertIn('google-site-verification=abc123', record['txt'])
        self.assertEqual(record['spf'], 'v=spf1 include:_spf.google.com ~all')
        self.assertEqual(record['dmarc'], 'v=DMARC1; p=reject; rua=mailto:dmarc@example.com')
        self.assertTrue(record['hasSpf'])
        self.assertTrue(record['hasDmarc'])
        self.assertEqual(record['emailProvider'], 'Google Workspace')
        self.assertNotIn('error', record)
        self.assertNotIn('errors', record)
        self.assertEqual(len(calls), 7)
        self.assertTrue(all(url.startswith('https://cloudflare-dns.com/dns-query?name=') for url in calls))
        self.assertIn('https://cloudflare-dns.com/dns-query?name=_dmarc.example.com&type=TXT', calls)

    def test_cname_hops_are_not_reported_as_addresses(self):
        [record] = dns_lookups(['www.example.com'], transport=doh_transport())
        self.assertEqual(record['a'], ['93.184.215.14'])
        self.assertEqual(record['cname'], ['example.com'])
        self.assertIsNone(record['spf'])
        self.assertIsNone(record['dmarc'])
        self.assertFalse(record['hasSpf'])
        self.assertFalse(record['hasDmarc'])
        self.assertIsNone(record['emailProvider'])

    def test_falls_back_to_google_when_primary_fails(self):
        for primary in (503, OSError('connection reset')):
            with self.subTest(primary=repr(primary)):
                calls = []
                [record] = dns_lookups(['example.com'], transport=doh_transport(calls=calls, primary=primary))
                self.assertTrue(record['found'])
                self.assertEqual(record['spf'], 'v=spf1 include:_spf.google.com ~all')
                self.assertTrue(record['hasDmarc'])
                self.assertNotIn('errors', record)
                self.assertEqual(len(calls), 14)
                self.assertEqual(calls[0], 'https://cloudflare-dns.com/dns-query?name=example.com&type=A')
                self.assertEqual(calls[1], 'https://dns.google/resolve?name=example.com&type=A')
                self.assertIn('https://dns.google/resolve?name=example.com&type=MX', calls)

    def test_all_endpoints_failing_yields_error_record(self):
        calls = []
        with self.assertRaises(DohError) as ctx:
            query_doh('example.com', 'A', transport=failing_doh_transport(calls))
        self.assertIn('cloudflare-dns.com', ctx.exception.reason)
        self.assertIn('dns.google', ctx.exception.reason)
        [record] = dns_lookups(['example.com'], transport=failing_doh_transport(calls))
        self.assertEqual(record['domain'], 'example.com')
        self.assertFalse(record['found'])
        self.assertTrue(record['error'].startswith('doh_failed'))

    def test_nxdomain_is_not_found_without_error(self):
        [record] = dns_lookups(['missing.example'], transport=doh_transport())
        self.assertFalse(record['found'])
        self.assertEqual(record['status'], 'NXDOMAIN')
        self.assertNotIn('error', record)

    def test_parse_txt_joins_chunks_and_unescapes(self):
        self.assertEqual(parse_txt('"v=spf1 " "-all"'), 'v=spf1 -all')
        self.assertEqual(parse_txt(r'"caf\195\169 \"ok\""'), 'café "ok"')
        self.assertEqual(parse_txt('plain text'), 'plain text')

    def test_email_provider_detection(self):
        expected = {
            'example.com': 'Google Workspace',
            'contoso.com': 'Microsoft 365',
            'proton-user.com': 'Proton Mail',
            'cf-user.com': 'Cloudflare Email Routing',
        }
        records = dns_lookups(list(expected), transport=doh_transport())
        self.assertEqual({r['domain']: r['emailProvider'] for r in records}, expected)
        self.assertEqual([r['domain'] for r in records], list(expected))
        self.assertEqual([m['priority'] for m in records[3]['mx']], [12, 86])
        self.assertEqual(detect_email_provider([], 'v=spf1 include:_spf.google.com ~all'), 'Google Workspace')
        self.assertEqual(detect_email_provider(['mx1.example.net'], 'v=spf1 include:spf.protection.outlook.com -all'),
                         'Microsoft 365')
        self.assertEqual(detect_email_provider(['eu-smtp-inbound-1.mimecast.com'], None), 'Mimecast')
        self.assertEqual(detect_email_provider(['mx.zoho.eu'], None), 'Zoho Mail')
        self.assertIsNone(detect_email_provider(['mail.notmimecast.com'], 'v=spf1 -all'))

    def test_dedupes_targets_resolving_to_the_same_domain(self):
        records = dns_lookups(['example.com', 'https://EXAMPLE.com/x'], transport=doh_transport())
        self.assertEqual(len(records), 1)

    def test_blocks_private_and_local_domains_without_network(self):
        transport = blocked_transport()
        queries = ['http://127.0.0.1/', '10.0.0.5', '[::1]', 'http://169.254.169.254/latest/meta-data/',
                   'printer.local', 'https://metadata.google.internal/computeMetadata/v1/', 'localhost',
                   '8.8.8.8', 'not a domain!!']
        records = dns_lookups(queries, transport=transport)
        self.assertEqual([r['query'] for r in records], queries)
        for record in records:
            with self.subTest(query=record['query']):
                self.assertFalse(record['found'])
                self.assertIn('domain', record)
        self.assertTrue(all(r['error'].startswith('blocked_domain') for r in records[:-1]))
        self.assertTrue(records[-1]['error'].startswith('invalid_query'))
        transport.assert_not_called()

    def test_env_override_allows_local_names_but_not_ip_literals(self):
        calls = []
        with mock.patch.dict(os.environ, {netguard.ALLOW_PRIVATE_ENV: '1'}):
            local, ip = dns_lookups(['printer.local', '10.0.0.5'], transport=doh_transport(calls=calls))
        self.assertNotIn('error', local)
        self.assertEqual(local['status'], 'NXDOMAIN')
        self.assertTrue(ip['error'].startswith('blocked_domain'))
        self.assertTrue(calls)
        self.assertTrue(all('printer.local' in url for url in calls))


class DnsCliTests(OfflineTestCase):
    def test_dns_jsonl_output(self):
        code, out, _ = run_cli(['dns', 'example.com', 'contoso.com', '--format', 'jsonl'],
                               {'dns': doh_transport()})
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith('\n'))
        lines = out.splitlines()
        self.assertEqual(len(lines), 2)
        records = [json.loads(line) for line in lines]
        self.assertEqual([r['domain'] for r in records], ['example.com', 'contoso.com'])
        self.assertEqual(records[1]['emailProvider'], 'Microsoft 365')
        for line, record in zip(lines, records):
            self.assertEqual(line, json.dumps(record, ensure_ascii=False, separators=(',', ':')))

    def test_to_jsonl_empty_and_unicode(self):
        self.assertEqual(cli.to_jsonl([]), '')
        self.assertEqual(cli.to_jsonl([{'name': 'café'}, {'n': 1}]), '{"name":"café"}\n{"n":1}\n')

    def test_dns_csv_embeds_mx_as_json(self):
        code, out, _ = run_cli(['dns', 'example.com', '--format', 'csv'], {'dns': doh_transport()})
        self.assertEqual(code, 0)
        [row] = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(row['a'], '93.184.215.14')
        self.assertEqual(row['hasSpf'], 'true')
        self.assertEqual(json.loads(row['mx'])[0]['host'], 'aspmx.l.google.com')

    def test_dns_blocks_private_targets(self):
        transport = blocked_transport()
        code, out, _ = run_cli(['dns', 'http://127.0.0.1/', 'printer.local'], {'dns': transport})
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual(len(records), 2)
        self.assertTrue(all(not r['found'] and r['error'].startswith('blocked_domain') for r in records))
        transport.assert_not_called()

    def test_targets_file_merges_with_positional_and_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'targets.txt')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('# domains to check\n\ncontoso.com\n  example.com  \n# done\ncontoso.com\n')
            code, out, _ = run_cli(['dns', 'example.com', '--targets-file', path, '--format', 'jsonl'],
                                   {'dns': doh_transport()})
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(line)['query'] for line in out.splitlines()], ['example.com', 'contoso.com'])

    def test_targets_file_from_stdin(self):
        stdin = io.StringIO('example.com\n# comment\n\nproton-user.com\n')
        with mock.patch.object(sys, 'stdin', stdin):
            code, out, _ = run_cli(['dns', '--targets-file', '-', '--format', 'jsonl'], {'dns': doh_transport()})
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(line)['emailProvider'] for line in out.splitlines()],
                         ['Google Workspace', 'Proton Mail'])

    def test_targets_file_works_for_other_subcommands(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'queries.txt')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('example.com\n8.8.8.8\n')
            code, out, _ = run_cli(['rdap', '--targets-file', path], {'rdap': rdap_transport()})
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual({r['query'] for r in records}, {'example.com', '8.8.8.8'})
        self.assertTrue(all(r['found'] for r in records))

    def test_missing_targets_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = os.path.join(tmp, 'empty.txt')
            with open(empty, 'w', encoding='utf-8') as handle:
                handle.write('# nothing here\n\n')
            for argv in (['dns'], ['rss', '--targets-file', empty],
                         ['tech', '--targets-file', os.path.join(tmp, 'missing.txt')]):
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as ctx:
                    run_cli(argv)
                self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(cli.CliError):
            cli.resolve_targets([], None)
        self.assertEqual(cli.resolve_targets(['a', ' b ', 'a', '']), ['a', 'b'])

    def test_version_is_0_6_1(self):
        self.assertEqual(__version__, '0.6.1')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main(['--version'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), 'web-intel 0.6.1')
        pyproject = (SRC_DIR.parent / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('version = "0.6.1"', pyproject)


# --------------------------------------------------------------------------- audit


def audit_transports(tech=None, dns=None, rdap=None):
    return {'tech': tech or tech_transport(), 'dns': dns or doh_transport(), 'rdap': rdap or rdap_transport()}


def status_transport(status):
    def transport(url, timeout, follow_redirects):
        return status, url, list(TECH_HEADERS), '<html><head><title>Gone</title></head></html>'
    return transport


class AuditTests(OfflineTestCase):
    def test_normalize_audit_target(self):
        cases = {
            'Example.COM': ('https://example.com', 'example.com'),
            'example.com:8443/path?q=1': ('https://example.com', 'example.com'),
            'http://www.example.com:8080/about?x=1': ('http://www.example.com:8080/about?x=1', 'www.example.com'),
            'https://Sub.Example.com/': ('https://Sub.Example.com/', 'sub.example.com'),
            '8.8.8.8': ('https://8.8.8.8', '8.8.8.8'),
            '2001:4860:4860::8888': ('https://[2001:4860:4860::8888]', '2001:4860:4860::8888'),
        }
        for target, expected in cases.items():
            with self.subTest(target=target):
                self.assertEqual(cli.normalize_audit_target(target), expected)
        for bad in ('', '   ', 'ftp://example.com', 'not a domain!!', 'http://'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cli.normalize_audit_target(bad)

    def test_domain_target_runs_every_engine(self):
        tech_calls, dns_calls, rdap_calls = [], [], []
        transports = audit_transports(tech_transport(tech_calls), doh_transport(calls=dns_calls),
                                      rdap_transport(rdap_calls))
        code, out, _ = run_cli(['audit', 'example.com'], transports)
        self.assertEqual(code, 0)
        [record] = json.loads(out)
        self.assertEqual(list(record), ['target', 'url', 'domain', 'status', 'tech', 'dns', 'rdap', 'errors'])
        self.assertEqual((record['target'], record['url'], record['domain']),
                         ('example.com', 'https://example.com', 'example.com'))
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['errors'], {})
        self.assertEqual(record['tech']['status'], 'ok')
        self.assertEqual(record['tech']['title'], 'Example Shop')
        self.assertEqual(record['dns']['emailProvider'], 'Google Workspace')
        self.assertTrue(record['dns']['hasSpf'] and record['dns']['hasDmarc'])
        self.assertEqual(record['rdap']['registrar'], 'RESERVED-Internet Assigned Numbers Authority')
        self.assertEqual(record['rdap']['events']['expiration'], '2027-08-13T04:00:00Z')
        self.assertTrue(tech_calls and tech_calls[0].startswith('https://example.com'))
        self.assertTrue(dns_calls and all('example.com' in url for url in dns_calls))
        self.assertEqual(len(rdap_calls), 1)
        self.assertTrue(rdap_calls[0].endswith('/domain/example.com'))

    def test_url_target_keeps_url_and_rdap_falls_back_to_parent_domain(self):
        tech_calls, rdap_calls = [], []
        transports = audit_transports(tech_transport(tech_calls), rdap=rdap_transport(rdap_calls))
        code, out, _ = run_cli(['audit', 'http://www.example.com/about'], transports)
        self.assertEqual(code, 0)
        [record] = json.loads(out)
        self.assertEqual(record['url'], 'http://www.example.com/about')
        self.assertEqual(record['domain'], 'www.example.com')
        self.assertEqual(tech_calls[0], 'http://www.example.com/about')
        self.assertEqual(record['dns']['domain'], 'www.example.com')
        self.assertEqual(record['dns']['cname'], ['example.com'])
        self.assertEqual(record['rdap']['query'], 'example.com')
        self.assertTrue(record['rdap']['found'])
        self.assertEqual([url.rsplit('/', 1)[-1] for url in rdap_calls], ['www.example.com', 'example.com'])
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['errors'], {})

    def test_partial_engine_failures_do_not_abort_the_batch(self):
        transports = audit_transports(tech=status_transport(404))
        with mock.patch.object(cli, 'run_rdap', side_effect=RuntimeError('rdap backend exploded')):
            code, out, _ = run_cli(['audit', 'example.com', 'contoso.com', '--format', 'jsonl'], transports)
        self.assertEqual(code, 0)
        records = [json.loads(line) for line in out.splitlines()]
        self.assertEqual([r['domain'] for r in records], ['example.com', 'contoso.com'])
        for record in records:
            self.assertEqual(record['status'], 'partial')
            self.assertEqual(set(record['errors']), {'tech', 'rdap'})
            self.assertTrue(record['errors']['tech'].startswith('http_error'))
            self.assertEqual(record['errors']['rdap'], 'RuntimeError: rdap backend exploded')
            self.assertEqual(record['tech']['httpStatus'], 404)
            self.assertIsNone(record['rdap'])
            self.assertTrue(record['dns']['found'])
        self.assertEqual(records[1]['dns']['emailProvider'], 'Microsoft 365')

    def test_dns_outage_and_ip_targets_are_reported_per_engine(self):
        calls = []
        code, out, _ = run_cli(['audit', 'example.com', '8.8.8.8'],
                               audit_transports(dns=failing_doh_transport(calls)))
        self.assertEqual(code, 0)
        domain, ip = json.loads(out)
        self.assertEqual(domain['status'], 'partial')
        self.assertEqual(set(domain['errors']), {'dns'})
        self.assertTrue(domain['errors']['dns'].startswith('doh_failed'))
        self.assertTrue(domain['rdap']['found'])
        self.assertTrue(calls)
        self.assertEqual((ip['url'], ip['domain']), ('https://8.8.8.8', '8.8.8.8'))
        self.assertTrue(ip['errors']['dns'].startswith('blocked_domain'))
        self.assertNotIn('rdap', ip['errors'])
        self.assertEqual(ip['rdap']['cidr'], '8.8.8.0/24')

    def test_blocked_and_invalid_targets_never_hit_the_network(self):
        transports = {name: blocked_transport() for name in cli.AUDIT_ENGINES}
        targets = PRIVATE_URLS + ['printer.local', 'ftp://example.com', 'not a domain!!']
        code, out, _ = run_cli(['audit'] + targets, transports)
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual([r['target'] for r in records], targets)
        kinds = {}
        for record in records:
            self.assertEqual(record['status'], 'error')
            self.assertEqual(set(record['errors']), {'target'})
            self.assertEqual([record[name] for name in cli.AUDIT_ENGINES], [None, None, None])
            kinds[record['target']] = record['errors']['target'].split(':', 1)[0]
        self.assertEqual({kinds[t] for t in PRIVATE_URLS + ['printer.local']}, {'blocked_target'})
        self.assertEqual(kinds['ftp://example.com'], 'invalid_target')
        self.assertEqual(kinds['not a domain!!'], 'invalid_target')
        for transport in transports.values():
            transport.assert_not_called()

    def test_csv_flattens_nested_sections(self):
        code, out, _ = run_cli(['audit', 'example.com', 'not a domain!!', '--format', 'csv'], audit_transports())
        self.assertEqual(code, 0)
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(len(rows), 2)
        ok, bad = rows
        self.assertEqual(list(ok)[:4], ['target', 'url', 'domain', 'status'])
        self.assertEqual(ok['status'], 'ok')
        self.assertEqual(ok['tech.title'], 'Example Shop')
        self.assertIsInstance(json.loads(ok['tech.technologies']), list)
        self.assertEqual(ok['dns.emailProvider'], 'Google Workspace')
        self.assertEqual(ok['dns.hasSpf'], 'true')
        self.assertEqual(json.loads(ok['dns.mx'])[0]['host'], 'aspmx.l.google.com')
        self.assertEqual(ok['rdap.events.registration'], '1995-08-14T04:00:00Z')
        self.assertEqual(ok['rdap.nameservers'], 'A.IANA-SERVERS.NET; B.IANA-SERVERS.NET')
        self.assertEqual(ok['errors'], '')
        self.assertEqual((bad['status'], bad['url'], bad['tech']), ('error', '', ''))
        self.assertTrue(bad['errors.target'].startswith('invalid_target'))

    def test_json_file_and_jsonl_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'targets.txt')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('# leads\ncontoso.com\n\nexample.com\nproton-user.com\n')
            out_path = os.path.join(tmp, 'out', 'audit.json')
            argv = ['audit', 'proton-user.com', '--targets-file', path, '--concurrency', '2']
            code, out, err = run_cli(argv + ['--out', out_path], audit_transports())
            self.assertEqual(code, 0)
            self.assertEqual(out, '')
            self.assertIn('Wrote 3 record(s)', err)
            with open(out_path, encoding='utf-8') as handle:
                as_json = json.load(handle)
            code, out, _ = run_cli(argv + ['--format', 'jsonl'], audit_transports())
        self.assertEqual(code, 0)
        lines = out.splitlines()
        as_jsonl = [json.loads(line) for line in lines]
        for line, record in zip(lines, as_jsonl):
            self.assertEqual(line, json.dumps(record, ensure_ascii=False, separators=(',', ':')))
        for records in (as_json, as_jsonl):
            self.assertEqual([r['domain'] for r in records], ['proton-user.com', 'contoso.com', 'example.com'])
            self.assertEqual([r['dns']['emailProvider'] for r in records],
                             ['Proton Mail', 'Microsoft 365', 'Google Workspace'])
            self.assertTrue(all(isinstance(r['tech'], dict) and isinstance(r['errors'], dict) for r in records))

    def test_help_and_usage_errors(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main(['audit', '--help'])
        self.assertEqual(ctx.exception.code, 0)
        for option in ('--targets-file', '--timeout', '--concurrency', '--format', '--out', '--verbose',
                       '--discover'):
            self.assertIn(option, out.getvalue())
        for argv in (['audit'], ['audit', 'example.com', '--format', 'xml'],
                     ['audit', 'example.com', '--concurrency', '0']):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as ctx:
                run_cli(argv)
            self.assertEqual(ctx.exception.code, 2)

    def test_module_entry_point_audit_help(self):
        env = dict(os.environ, PYTHONPATH=str(SRC_DIR))
        proc = subprocess.run([sys.executable, '-m', 'web_intel', 'audit', '--help'], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('usage: web-intel audit', proc.stdout)


# --------------------------------------------------------------------------- audit --discover

DISCOVER_ROBOTS = ROBOTS_TXT + '\nUser-agent: GPTBot\nDisallow: /\n'
DISCOVER_LLMS = '# Example Shop\n\n> Hand-made widgets.\n\n## Docs\n- [Guide](https://example.com/guide)\n'
DISCOVER_SECURITY = 'Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z\n'
DISCOVER_ROUTES = {
    'https://example.com/robots.txt': DISCOVER_ROBOTS,
    'https://example.com/llms.txt': DISCOVER_LLMS,
    'https://example.com/.well-known/security.txt': DISCOVER_SECURITY,
}
TEXT_PLAIN = [('Content-Type', 'text/plain; charset=utf-8')]
PROFILE_KEYS = ['target', 'url', 'domain', 'status', 'tech', 'dns', 'rdap', 'discover', 'errors']
AUDIT_KEYS = ['target', 'url', 'domain', 'status', 'tech', 'dns', 'rdap', 'errors']


def discover_transport(calls=None, error=None, routes=None):
    """Fake ``discover`` transport: ``routes`` bodies are served as 200 text, the rest as 404."""
    routes = DISCOVER_ROUTES if routes is None else routes

    def transport(url, timeout):
        if calls is not None:
            calls.append(url)
        if error is not None:
            raise error
        if url in routes:
            return 200, url, list(TEXT_PLAIN), routes[url]
        return 404, url, list(TEXT_PLAIN), 'Not Found'
    return transport


class AuditDiscoverTests(OfflineTestCase):
    def transports(self, discover=None, **kwargs):
        transports = audit_transports(**kwargs)
        transports['discover'] = discover or discover_transport()
        return transports

    def test_default_audit_schema_is_unchanged_and_never_runs_discover(self):
        discover = blocked_transport()
        transports = self.transports(discover=discover)
        code, out, _ = run_cli(['audit', 'example.com'], transports)
        self.assertEqual(code, 0)
        [record] = json.loads(out)
        self.assertEqual(list(record), AUDIT_KEYS)
        self.assertEqual(record['status'], 'ok')
        [direct] = cli.run_audit(['example.com'], transports=self.transports(discover=discover))
        self.assertEqual(list(direct), AUDIT_KEYS)
        single = cli.audit_target('example.com', transports=self.transports(discover=discover))
        self.assertEqual(list(single), AUDIT_KEYS)
        self.assertEqual(cli.PROFILE_ENGINES, ('tech', 'dns', 'rdap', 'discover'))
        self.assertEqual(cli.AUDIT_ENGINES, ('tech', 'dns', 'rdap'))
        discover.assert_not_called()

    def test_discover_flag_merges_ai_readiness_section(self):
        calls = []
        code, out, _ = run_cli(['audit', 'example.com', '--discover'], self.transports(discover_transport(calls)))
        self.assertEqual(code, 0)
        [record] = json.loads(out)
        self.assertEqual(list(record), PROFILE_KEYS)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['errors'], {})
        self.assertEqual(record['tech']['title'], 'Example Shop')
        self.assertEqual(record['dns']['emailProvider'], 'Google Workspace')
        self.assertTrue(record['rdap']['found'])
        section = record['discover']
        self.assertEqual((section['status'], section['origin']), ('ok', 'https://example.com'))
        ai = section['aiReadiness']
        self.assertTrue(ai['hasRobotsTxt'] and ai['hasLlmsTxt'] and ai['hasSecurityTxt'])
        self.assertTrue(ai['hasSitemapDirective'])
        self.assertFalse(ai['hasLlmsFullTxt'])
        self.assertEqual(section['robots']['sitemaps'], ['https://example.com/sitemap_index.xml'])
        self.assertIn('GPTBot', section['robots']['aiCrawlers']['blocked'])
        self.assertEqual(section['llms']['title'], 'Example Shop')
        self.assertEqual(section['securityTxt']['contact'], ['mailto:security@example.com'])
        self.assertIn('https://example.com/llms.txt', calls)
        self.assertTrue(all(url.startswith('https://example.com/') for url in calls))

    def test_discover_uses_the_origin_of_url_targets_and_flattens_to_csv(self):
        calls = []
        code, out, _ = run_cli(['audit', 'http://www.example.com/about', '--discover'],
                               self.transports(discover_transport(calls)))
        self.assertEqual(code, 0)
        [record] = json.loads(out)
        self.assertEqual(record['discover']['origin'], 'http://www.example.com')
        self.assertEqual(record['discover']['status'], 'ok')
        self.assertFalse(record['discover']['aiReadiness']['hasLlmsTxt'])
        self.assertTrue(calls and all(url.startswith('http://www.example.com/') for url in calls))
        code, out, _ = run_cli(['audit', 'example.com', '--discover', '--format', 'csv'], self.transports())
        self.assertEqual(code, 0)
        [row] = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['discover.aiReadiness.hasLlmsTxt'], 'true')
        self.assertEqual(row['discover.origin'], 'https://example.com')
        self.assertEqual(row['dns.emailProvider'], 'Google Workspace')

    def test_unreachable_discover_is_a_partial_result(self):
        transports = self.transports(discover_transport(error=OSError('connection refused')))
        code, out, _ = run_cli(['audit', 'example.com', 'contoso.com', '--discover', '--format', 'jsonl'],
                               transports)
        self.assertEqual(code, 0)
        records = [json.loads(line) for line in out.splitlines()]
        self.assertEqual([r['domain'] for r in records], ['example.com', 'contoso.com'])
        # The fake RDAP registry only knows example.com, so contoso.com also reports an rdap error.
        self.assertEqual([set(r['errors']) for r in records], [{'discover'}, {'discover', 'rdap'}])
        for record in records:
            self.assertEqual(record['status'], 'partial')
            self.assertEqual(record['discover']['status'], 'error')
            self.assertIn('robots', record['errors']['discover'])
            self.assertIn('connection refused', record['errors']['discover'])
            self.assertEqual(record['tech']['status'], 'ok')
            self.assertTrue(record['dns']['found'])

    def test_discover_engine_exception_and_every_engine_failing(self):
        with mock.patch.object(cli, 'run_discover', side_effect=RuntimeError('discover exploded')):
            [record] = cli.run_audit(['example.com'], transports=self.transports(), include_discover=True)
        self.assertEqual(record['status'], 'partial')
        self.assertIsNone(record['discover'])
        self.assertEqual(record['errors'], {'discover': 'RuntimeError: discover exploded'})
        transports = self.transports(discover=discover_transport(error=OSError('down')),
                                     tech=status_transport(404), dns=failing_doh_transport([]))
        with mock.patch.object(cli, 'run_rdap', side_effect=RuntimeError('rdap down')):
            [record] = cli.run_audit(['example.com'], transports=transports, include_discover=True)
        self.assertEqual(record['status'], 'error')
        self.assertEqual(set(record['errors']), set(cli.PROFILE_ENGINES))
        transports = self.transports(tech=status_transport(404), dns=failing_doh_transport([]))
        with mock.patch.object(cli, 'run_rdap', side_effect=RuntimeError('rdap down')):
            [record] = cli.run_audit(['example.com'], transports=transports, include_discover=True)
        self.assertEqual(record['status'], 'partial')
        self.assertEqual(set(record['errors']), {'tech', 'dns', 'rdap'})

    def test_blocked_and_invalid_targets_with_discover_never_hit_the_network(self):
        transports = {name: blocked_transport() for name in cli.PROFILE_ENGINES}
        targets = PRIVATE_URLS + ['printer.local', 'not a domain!!']
        code, out, _ = run_cli(['audit', '--discover'] + targets, transports)
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual([r['target'] for r in records], targets)
        for record in records:
            self.assertEqual(list(record), PROFILE_KEYS)
            self.assertEqual(record['status'], 'error')
            self.assertEqual(set(record['errors']), {'target'})
            self.assertEqual([record[name] for name in cli.PROFILE_ENGINES], [None, None, None, None])
        for transport in transports.values():
            transport.assert_not_called()


if __name__ == '__main__':
    unittest.main()
