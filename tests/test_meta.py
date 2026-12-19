"""Offline tests for the ``meta`` engine (structured page metadata & B2B key-page extraction).

No test touches the network: every engine call gets an in-memory fake transport, and the SSRF
tests use a transport that must never be called.
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import unittest
from unittest import mock

from web_intel import cli, netguard
from web_intel.meta.main import run_lookups
from web_intel.meta.parser import parse_meta

PRIVATE_URLS = [
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/admin',
]

META_HTML = '''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>  Example   Corp  — Widgets  </title>
<meta name="description" content="We build widgets for the modern web.">
<meta name="robots" content="index, follow">
<link rel="canonical" href="https://example.com/">
<link rel="icon" href="/favicon.ico">
<link rel="manifest" href="/site.webmanifest">
<link rel="alternate" type="application/rss+xml" title="Blog feed" href="/feed.xml">
<link rel="alternate" hreflang="fr" href="https://example.com/fr/">
<link rel="alternate" hreflang="de" href="https://example.com/de/">
<meta property="og:title" content="Example Corp">
<meta property="og:description" content="Widgets, the modern way.">
<meta property="og:image" content="https://example.com/og.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@example">
<script type="application/ld+json">
{"@context": "https://schema.org", "@graph": [
  {"@type": "Organization", "name": "Example Corp", "url": "https://example.com", "sameAs": ["https://twitter.com/exampleorg", "https://www.linkedin.com/company/example-corp"]},
  {"@type": "WebSite", "name": "Example Corp Site", "url": "https://example.com"}
]}
</script>
<script type="application/ld+json">not even json</script>
<script type="application/ld+json">{"@type": "Product", "name": "Widget Pro", "description": "A fine widget."}</script>
</head>
<body>
<h1>Welcome to Example Corp</h1>
<h2>Our widgets</h2>
<h2>Our team</h2>
<script>var hidden = "this text must not count towards wordCount";</script>
<style>.hidden { display: none; } /* not counted either */</style>
<p>We build sturdy widgets by hand, every single day of the week.</p>
<a href="/pricing">Pricing</a>
<a href="/docs/api">Docs</a>
<a href="https://boards.greenhouse.io/examplecorp">Careers</a>
<a href="/blog/launch">Blog</a>
<a href="/about-us">About</a>
<a href="https://twitter.com/exampleorg">Twitter</a>
<a href="https://www.linkedin.com/company/example-corp">LinkedIn</a>
<a href="mailto:hello@examplecorp.io">Contact us</a>
<a href="mailto:you@example.com">Placeholder</a>
</body>
</html>'''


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


# --------------------------------------------------------------------------- parse_meta


class ParseMetaTests(unittest.TestCase):
    def test_full_page_signals(self):
        record = parse_meta(META_HTML, 'https://example.com/')
        self.assertEqual(record['lang'], 'en')
        self.assertEqual(record['charset'], 'utf-8')
        self.assertEqual(record['robotsMeta'], 'index, follow')
        self.assertEqual(record['favicon'], 'https://example.com/favicon.ico')
        self.assertEqual(record['manifestUrl'], 'https://example.com/site.webmanifest')
        self.assertEqual(record['canonicalUrl'], 'https://example.com/')
        self.assertEqual(record['title'], 'Example Corp — Widgets')
        self.assertEqual(record['description'], 'We build widgets for the modern web.')

        self.assertEqual(record['openGraph']['title'], 'Example Corp')
        self.assertEqual(record['openGraph']['image'], 'https://example.com/og.png')
        self.assertEqual(record['twitterCard']['card'], 'summary_large_image')
        self.assertEqual(record['twitterCard']['site'], '@example')

        # JSON-LD: @graph (Organization, WebSite) + a bare single dict (Product), tolerating
        # the malformed block between them.
        self.assertIn('Organization', record['jsonLd']['types'])
        self.assertIn('WebSite', record['jsonLd']['types'])
        self.assertIn('Product', record['jsonLd']['types'])
        org = next(item for item in record['jsonLd']['items'] if item.get('type') == 'Organization')
        self.assertEqual(org['name'], 'Example Corp')
        self.assertIn('https://twitter.com/exampleorg', org['sameAs'])
        self.assertIn('https://www.linkedin.com/company/example-corp', org['sameAs'])

        self.assertEqual(record['headings']['h1'], ['Welcome to Example Corp'])
        self.assertEqual(record['headings']['h2'], ['Our widgets', 'Our team'])

        self.assertEqual(record['feeds'],
                         [{'url': 'https://example.com/feed.xml', 'type': 'application/rss+xml',
                           'title': 'Blog feed'}])
        self.assertEqual({h['lang'] for h in record['hreflang']}, {'fr', 'de'})

        self.assertEqual(record['keyPages']['pricing'], 'https://example.com/pricing')
        self.assertEqual(record['keyPages']['docs'], 'https://example.com/docs/api')
        self.assertEqual(record['keyPages']['careers'], 'https://boards.greenhouse.io/examplecorp')
        self.assertEqual(record['keyPages']['blog'], 'https://example.com/blog/launch')
        self.assertEqual(record['keyPages']['about'], 'https://example.com/about-us')

        self.assertIn('https://x.com/exampleorg', record['socialLinks']['x'])
        self.assertIn('https://www.linkedin.com/company/example-corp', record['socialLinks']['linkedin'])
        self.assertIn('hello@examplecorp.io', record['emails'])
        self.assertNotIn('you@example.com', record['emails'])

    def test_malformed_jsonld_only_block_yields_no_jsonld(self):
        html = '<html><head><script type="application/ld+json">not even json</script></head><body></body></html>'
        record = parse_meta(html, 'https://example.com/')
        self.assertIsNone(record['jsonLd'])

    def test_wordcount_excludes_script_and_style(self):
        html = ('<html><body><p>alpha beta gamma</p>'
                '<script>document.write("one two three four five six")</script>'
                '<style>.a{color:red} /* seven eight */</style></body></html>')
        record = parse_meta(html, 'https://example.com/')
        self.assertEqual(record['wordCount'], 3)


# --------------------------------------------------------------------------- SSRF


class SsrfTests(OfflineTestCase):
    def test_blocks_private_targets_without_network(self):
        transport = blocked_transport()
        records = run_lookups(PRIVATE_URLS, transport=transport, sleep=no_sleep)
        self.assertEqual(len(records), len(PRIVATE_URLS))
        for record in records:
            self.assertEqual(record['status'], 'error')
            self.assertEqual(record['errorCategory'], 'blocked_url')
        transport.assert_not_called()

    def test_blocks_redirect_to_private_host(self):
        def transport(url, timeout, follow_redirects):
            return 200, 'http://10.0.0.1/', [('Content-Type', 'text/html')], '<html></html>'
        [record] = run_lookups(['https://example.com/'], transport=transport, sleep=no_sleep)
        self.assertEqual(record['status'], 'error')
        self.assertEqual(record['errorCategory'], 'blocked_url')


# --------------------------------------------------------------------------- retry / http errors


class RetryAndErrorTests(OfflineTestCase):
    def test_retries_transient_status(self):
        pending = [503, 200]

        def transport(url, timeout, follow_redirects):
            status = pending.pop(0) if pending else 200
            return status, url, [('Content-Type', 'text/html; charset=utf-8')], META_HTML
        [record] = run_lookups(['https://example.com/'], transport=transport, sleep=no_sleep)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['attempts'], 2)

    def test_http_404_is_an_error_record(self):
        def transport(url, timeout, follow_redirects):
            return 404, url, [('Content-Type', 'text/html')], '<html>not found</html>'
        [record] = run_lookups(['https://example.com/'], transport=transport, sleep=no_sleep)
        self.assertEqual(record['status'], 'error')
        self.assertEqual(record['errorCategory'], 'http_error')
        self.assertEqual(record['httpStatus'], 404)


# --------------------------------------------------------------------------- CLI output


class CliMetaOutputTests(OfflineTestCase):
    def transport(self):
        def _transport(url, timeout, follow_redirects):
            return 200, url, [('Content-Type', 'text/html; charset=utf-8')], META_HTML
        return _transport

    def test_json_output(self):
        code, out, _err = run_cli(['meta', 'https://example.com/'], {'meta': self.transport()})
        self.assertEqual(code, 0)
        [record] = json.loads(out)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['title'], 'Example Corp — Widgets')

    def test_jsonl_output(self):
        code, out, _err = run_cli(['meta', 'https://example.com/', '--format', 'jsonl'],
                                  {'meta': self.transport()})
        self.assertEqual(code, 0)
        lines = out.strip('\n').splitlines()
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[0])
        self.assertEqual(record['status'], 'ok')

    def test_csv_output(self):
        code, out, _err = run_cli(['meta', 'https://example.com/', '--format', 'csv'],
                                  {'meta': self.transport()})
        self.assertEqual(code, 0)
        reader = csv.DictReader(io.StringIO(out))
        rows = list(reader)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['status'], 'ok')
        self.assertIn('keyPages.pricing', reader.fieldnames)


if __name__ == '__main__':
    unittest.main()
