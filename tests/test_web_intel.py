"""Offline unit tests for web-intel-cli: the four engines, the CLI and the SSRF guard.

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

from web_intel import __version__, cli, netguard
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


if __name__ == '__main__':
    unittest.main()
