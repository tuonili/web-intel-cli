"""Offline tests for ``web-intel discover`` (AI readiness & well-known site files).

Every test uses an in-memory fake transport; the SSRF tests use a transport that must never
be called, and the urllib transport is exercised with a mocked opener.
"""
from __future__ import annotations

import contextlib
import csv
import email.message
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from web_intel import cli, netguard
from web_intel.discover import client
from web_intel.discover.client import MAX_BODY_BYTES, MAX_REDIRECTS, FetchError, cap_text, fetch
from web_intel.discover.main import (AI_CRAWLERS, SECTION_KEYS, count_lines, discover_target, evaluate_ai_crawlers,
                                     normalize_target, parse_iso8601, parse_llms, parse_robots,
                                     parse_security_txt, run_discover)
from web_intel.netguard import BlockedURLError

SRC_DIR = Path(__file__).resolve().parents[1] / 'src'
NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
ORIGIN = 'https://example.com'
TEXT_HEADERS = (('Content-Type', 'text/plain; charset=utf-8'),)
PROBE_PATHS = ('/robots.txt', '/llms.txt', '/llms-full.txt', '/.well-known/security.txt', '/ads.txt', '/humans.txt')
PRIVATE_TARGETS = [
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/admin',
    'http://localhost:8080/',
    'localhost',
    '127.0.0.1',
    '[::1]',
    '2130706433',
    'printer.local',
    'http://[fd00::1]/',
]

ROBOTS = '''# robots.txt for example.com
User-agent: *
Disallow: /admin
Allow: /

User-agent: GPTBot
User-agent: CCBot
Disallow: /

User-agent: ClaudeBot
Allow: /
Disallow: /private/

Sitemap: https://example.com/sitemap.xml
Sitemap: https://example.com/sitemap.xml
Sitemap: https://example.com/news-sitemap.xml
'''

LLMS = '''# Example Corp

> Example Corp builds widgets — fast.
> Docs written for LLMs.

Some intro text with an inline [link](https://example.com/intro).

## Docs

- [Quick start](https://example.com/docs/start.md): Get going
- [API reference](https://example.com/docs/api.md "API")

## Optional

- [Blog](https://example.com/blog/)
![logo](https://example.com/logo.png)

```markdown
## Not a section
[not counted](https://example.com/fenced)
```
'''

LLMS_FULL = '# Example Corp (full)\n\n## Guide\nRead [this](https://example.com/guide).\n\n## FAQ\nNothing here.\n'

SECURITY = '''# Security contacts
Contact: mailto:security@example.com
CONTACT: https://example.com/security
Expires: 2027-12-31T23:59:59.000Z
Encryption: https://example.com/pgp-key.txt
Policy: https://example.com/security-policy
Canonical: https://example.com/.well-known/security.txt
Acknowledgements: https://example.com/hall-of-fame
Preferred-Languages: en, de
Unknown-Field: ignored
'''

SIGNED_SECURITY = '''-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

Contact: mailto:security@example.org
Expires: 2026-01-01T00:00:00Z
- -----dash escaped line-----
-----BEGIN PGP SIGNATURE-----

iQIzBAEBCAAdFiEE
-----END PGP SIGNATURE-----
'''

ADS = '# ads.txt\ngoogle.com, pub-0000000000000000, DIRECT, f08c47fec0942fa0\n\n   # reseller below\nexample-exchange.com, 123, RESELLER\n'
HUMANS = '/* TEAM */\nDeveloper: Jane Doe\n\n# note\nLocation: Berlin\n'
HTML_404 = '<!DOCTYPE html><html><head><title>Not found</title></head><body>Oops</body></html>'


class FakeSite:
    """In-memory transport: ``routes`` maps a URL to a body (200), ``(status, headers, body)`` or an exception."""

    def __init__(self, routes=None, default=None):
        self.routes = dict(routes or {})
        self.default = default
        self.calls = []
        self._lock = threading.Lock()

    def __call__(self, url, timeout):
        with self._lock:
            self.calls.append(url)
        route = self.routes.get(url, self.default)
        if route is None:
            return 404, url, list(TEXT_HEADERS), 'Not Found'
        if isinstance(route, BaseException):
            raise route
        if isinstance(route, str):
            return 200, url, list(TEXT_HEADERS), route
        status, headers, body = route
        return status, url, list(headers), body


class SlowSite(FakeSite):
    """FakeSite that records how many requests run at the same time."""

    def __init__(self):
        super().__init__({})
        self.active = 0
        self.peak = 0
        self._gauge = threading.Lock()

    def __call__(self, url, timeout):
        with self._gauge:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(0.003)
            return super().__call__(url, timeout)
        finally:
            with self._gauge:
                self.active -= 1


def full_site(overrides=None, origin=ORIGIN):
    bodies = (ROBOTS, LLMS, LLMS_FULL, SECURITY, ADS, HUMANS)
    routes = {origin + path: body for path, body in zip(PROBE_PATHS, bodies)}
    routes.update(overrides or {})
    return FakeSite(routes)


def blocked_transport():
    return mock.Mock(side_effect=AssertionError('network transport must not be called'))


def run_cli(argv, transports=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv, transports=transports)
    return code, out.getvalue(), err.getvalue()


def ai_of(text):
    return evaluate_ai_crawlers(parse_robots(text)['groups'])


class OfflineTestCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(netguard.ALLOW_PRIVATE_ENV, None)


# --------------------------------------------------------------------------- targets


class NormalizeTargetTests(OfflineTestCase):
    def test_normalize_target(self):
        cases = {
            'example.com': 'https://example.com',
            ' Example.COM. ': 'https://example.com',
            'example.com/about?x=1': 'https://example.com',
            'http://Example.com:8080/path?q=1#frag': 'http://example.com:8080',
            'HTTPS://www.Example.com/': 'https://www.example.com',
            'https://bücher.de/x': 'https://xn--bcher-kva.de',
            '[2606:4700::1111]': 'https://[2606:4700::1111]',
        }
        for target, origin in cases.items():
            with self.subTest(target=target):
                self.assertEqual(normalize_target(target), origin)

    def test_invalid_targets_are_error_records_without_requests(self):
        transport = blocked_transport()
        for target in ('', '   ', None, 'ftp://example.com', 'file:///etc/passwd', 'not a domain!!', 'https://',
                       'mailto:security@example.com', 'https://' + 'alice' + '@example.com/', 'https://example.com:99999/'):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    normalize_target(target)
                record = discover_target(target, transport=transport, now=NOW)
                self.assertEqual(record['status'], 'error')
                self.assertTrue(record['errors']['target'].startswith('invalid_target'), record['errors'])
                self.assertIsNone(record['aiReadiness'])
                self.assertTrue(all(record[key] is None for key in SECTION_KEYS))
                self.assertEqual(record['checkedAt'], '2026-12-13T12:00:00Z')
        transport.assert_not_called()


# --------------------------------------------------------------------------- robots.txt


class RobotsTests(OfflineTestCase):
    def test_mixed_ai_crawler_rules(self):
        parsed = parse_robots(ROBOTS)
        self.assertEqual(parsed['sitemaps'], ['https://example.com/sitemap.xml',
                                              'https://example.com/news-sitemap.xml'])
        ai = evaluate_ai_crawlers(parsed['groups'])
        self.assertEqual(ai['blocked'], ['GPTBot', 'CCBot'])
        self.assertEqual(ai['allowed'], ['ClaudeBot'])
        self.assertFalse(ai['wildcardDisallowAll'])
        self.assertEqual(ai['policy'], 'partial_block')
        self.assertEqual(set(ai['bots']), set(AI_CRAWLERS))
        self.assertEqual(ai['bots']['ChatGPT-User'], 'unspecified')
        self.assertEqual(ai['bots']['ClaudeBot'], 'allowed')

    def test_wildcard_disallow_all(self):
        ai = ai_of('User-agent: *\nDisallow: /\n')
        self.assertTrue(ai['wildcardDisallowAll'])
        self.assertEqual(ai['blocked'], list(AI_CRAWLERS))
        self.assertEqual(ai['policy'], 'block_all')

    def test_wildcard_allow_overrides_disallow(self):
        ai = ai_of('User-agent: *\nDisallow: /\nAllow: /\n')
        self.assertFalse(ai['wildcardDisallowAll'])
        self.assertEqual(ai['blocked'], [])
        self.assertEqual(ai['policy'], 'unspecified')

    def test_specific_group_beats_wildcard(self):
        ai = ai_of('User-agent: *\nDisallow: /\n\nUser-agent: GPTBot\nAllow: /\n')
        self.assertTrue(ai['wildcardDisallowAll'])
        self.assertEqual(ai['allowed'], ['GPTBot'])
        self.assertEqual(len(ai['blocked']), len(AI_CRAWLERS) - 1)
        self.assertEqual(ai['policy'], 'partial_block')

    def test_every_ai_crawler_blocked_by_name(self):
        text = ''.join(f'User-agent: {bot}\n' for bot in AI_CRAWLERS) + 'Disallow: /\n'
        ai = ai_of(text)
        self.assertFalse(ai['wildcardDisallowAll'])
        self.assertEqual(ai['policy'], 'block_all')

    def test_rule_details(self):
        cases = [
            ('User-agent: GPTBot\nDisallow:\n', 'allow', ['GPTBot'], []),
            ('user-agent: gptbot/1.1 # comment\nDISALLOW: / \n', 'partial_block', [], ['GPTBot']),
            ('User-agent: ClaudeBot\nDisallow: /*\n', 'partial_block', [], ['ClaudeBot']),
            ('User-agent: CCBot\nDisallow: /private/\n', 'allow', ['CCBot'], []),
            ('User-agent: *\nDisallow: /admin\n', 'unspecified', [], []),
            ('User-agent: GPTBot\nDisallow: /\nUser-agent: CCBot\nAllow: /\n', 'partial_block', ['CCBot'], ['GPTBot']),
            ('User-agent: GPTBot\nSitemap: https://e.com/s.xml\nUser-agent: CCBot\nDisallow: /\n',
             'partial_block', [], ['GPTBot', 'CCBot']),
            ('', 'unspecified', [], []),
        ]
        for text, policy, allowed, blocked in cases:
            with self.subTest(text=text):
                ai = ai_of(text)
                self.assertEqual(ai['policy'], policy)
                self.assertEqual(ai['allowed'], allowed)
                self.assertEqual(ai['blocked'], blocked)
        self.assertEqual(parse_robots('User-agent: GPTBot\nSitemap: https://e.com/s.xml\n')['sitemaps'],
                         ['https://e.com/s.xml'])

    def test_robots_section_in_record(self):
        record = discover_target('example.com', transport=full_site(), now=NOW)
        robots = record['robots']
        self.assertTrue(robots['found'])
        self.assertEqual(robots['httpStatus'], 200)
        self.assertEqual(len(robots['sitemaps']), 2)
        self.assertEqual(robots['aiCrawlers']['policy'], 'partial_block')
        self.assertEqual(record['aiReadiness']['aiCrawlerPolicy'], 'partial_block')
        self.assertTrue(record['aiReadiness']['hasSitemapDirective'])

    def test_missing_and_soft_404_robots(self):
        for route in (None, (410, TEXT_HEADERS, 'Gone'), (200, [('Content-Type', 'text/html')], HTML_404)):
            routes = {ORIGIN + '/robots.txt': route} if route else {}
            with self.subTest(route=route):
                record = discover_target('example.com', transport=FakeSite(routes), now=NOW)
                robots = record['robots']
                self.assertFalse(robots['found'])
                self.assertEqual(robots['sitemaps'], [])
                self.assertEqual(robots['aiCrawlers']['policy'], 'unspecified')
                self.assertFalse(robots['aiCrawlers']['wildcardDisallowAll'])
                self.assertFalse(record['aiReadiness']['hasRobotsTxt'])
                self.assertEqual(record['status'], 'ok')
                self.assertEqual(record['errors'], {})


# --------------------------------------------------------------------------- llms.txt


class LlmsTests(OfflineTestCase):
    def test_parse_llms(self):
        parsed = parse_llms(LLMS)
        self.assertEqual(parsed['title'], 'Example Corp')
        self.assertEqual(parsed['summary'], 'Example Corp builds widgets — fast. Docs written for LLMs.')
        self.assertEqual(parsed['sections'], ['Docs', 'Optional'])
        self.assertEqual(parsed['linkCount'], 4)

    def test_parse_llms_without_title_or_summary(self):
        self.assertEqual(parse_llms('just text\n## Only\n'),
                         {'title': None, 'summary': None, 'sections': ['Only'], 'linkCount': 0})
        self.assertEqual(parse_llms('#hashtag\n# C# Guide\n')['title'], 'C# Guide')

    def test_llms_sections_in_record(self):
        record = discover_target('https://example.com/some/page', transport=full_site(), now=NOW)
        llms, full = record['llms'], record['llmsFull']
        self.assertEqual(llms, {'found': True, 'httpStatus': 200, 'bytes': len(LLMS.encode('utf-8')),
                                'title': 'Example Corp',
                                'summary': 'Example Corp builds widgets — fast. Docs written for LLMs.',
                                'sections': ['Docs', 'Optional'], 'linkCount': 4, 'truncated': False})
        self.assertEqual(full['title'], 'Example Corp (full)')
        self.assertIsNone(full['summary'])
        self.assertEqual(full['sections'], ['Guide', 'FAQ'])
        self.assertEqual(full['linkCount'], 1)
        self.assertTrue(record['aiReadiness']['hasLlmsTxt'])
        self.assertTrue(record['aiReadiness']['hasLlmsFullTxt'])

    def test_missing_soft_404_and_truncated_llms(self):
        big = '# Big\n' + 'a' * (300 * 1024)
        site = FakeSite({ORIGIN + '/llms.txt': (200, [('Content-Type', 'text/html')], HTML_404),
                         ORIGIN + '/llms-full.txt': big})
        record = discover_target('example.com', transport=site, now=NOW)
        self.assertEqual(record['llms'], {'found': False, 'httpStatus': 200, 'bytes': 0, 'title': None,
                                          'summary': None, 'sections': [], 'linkCount': 0, 'truncated': False})
        self.assertEqual(record['llmsFull']['bytes'], MAX_BODY_BYTES)
        self.assertTrue(record['llmsFull']['truncated'])
        self.assertEqual(record['llmsFull']['title'], 'Big')
        self.assertFalse(record['aiReadiness']['hasLlmsTxt'])
        self.assertTrue(record['aiReadiness']['hasLlmsFullTxt'])


# --------------------------------------------------------------------------- security.txt


class SecurityTxtTests(OfflineTestCase):
    def test_parse_security_txt(self):
        fields = parse_security_txt(SECURITY, NOW)
        self.assertEqual(fields['contact'], ['mailto:security@example.com', 'https://example.com/security'])
        self.assertEqual(fields['expires'], '2027-12-31T23:59:59.000Z')
        self.assertIs(fields['expired'], False)
        self.assertEqual(fields['encryption'], ['https://example.com/pgp-key.txt'])
        self.assertEqual(fields['policy'], ['https://example.com/security-policy'])
        self.assertEqual(fields['canonical'], ['https://example.com/.well-known/security.txt'])
        self.assertEqual(fields['acknowledgments'], ['https://example.com/hall-of-fame'])
        self.assertEqual(fields['preferredLanguages'], ['en, de'])
        self.assertNotIn('signed', fields)

    def test_expires_check(self):
        cases = {
            '2026-01-01T00:00:00Z': True,
            '2026-12-13T13:00:00+02:00': True,
            '2026-12-13T12:30:00.123456789Z': False,
            '2027-01-01': False,
            '2026-12-13T11:59:59-00:00': True,
        }
        for value, expired in cases.items():
            with self.subTest(value=value):
                fields = parse_security_txt(f'Contact: mailto:a@example.com\nExpires: {value}\n', NOW)
                self.assertEqual(fields['expires'], value)
                self.assertIs(fields['expired'], expired)
        fields = parse_security_txt('Expires: next tuesday\n', NOW)
        self.assertEqual(fields['expires'], 'next tuesday')
        self.assertNotIn('expired', fields)
        self.assertNotIn('expires', parse_security_txt('Contact: mailto:a@example.com\n', NOW))
        self.assertEqual(parse_iso8601('2027-01-01'), datetime(2027, 1, 1, tzinfo=timezone.utc))
        self.assertIsNone(parse_iso8601('2027-13-01T00:00:00Z'))

    def test_pgp_signed_security_txt(self):
        fields = parse_security_txt(SIGNED_SECURITY, NOW)
        self.assertEqual(fields['contact'], ['mailto:security@example.org'])
        self.assertIs(fields['expired'], True)
        self.assertTrue(fields['signed'])

    def test_well_known_security_txt(self):
        site = full_site()
        security = discover_target('example.com', transport=site, now=NOW)['securityTxt']
        self.assertTrue(security['found'])
        self.assertEqual(security['url'], ORIGIN + '/.well-known/security.txt')
        self.assertEqual(security['httpStatus'], 200)
        self.assertEqual(list(security)[:6], ['found', 'url', 'httpStatus', 'contact', 'expires', 'expired'])
        self.assertIs(security['expired'], False)
        self.assertNotIn(ORIGIN + '/security.txt', site.calls)

    def test_fallback_to_root_security_txt(self):
        for status in (404, 410):
            with self.subTest(status=status):
                site = FakeSite({ORIGIN + '/.well-known/security.txt': (status, TEXT_HEADERS, 'missing'),
                                 ORIGIN + '/security.txt': 'Contact: mailto:sec@example.com\nExpires: 2020-01-01T00:00:00Z\n'})
                record = discover_target('example.com', transport=site, now=NOW)
                security = record['securityTxt']
                self.assertTrue(security['found'])
                self.assertEqual(security['url'], ORIGIN + '/security.txt')
                self.assertEqual(security['contact'], ['mailto:sec@example.com'])
                self.assertIs(security['expired'], True)
                self.assertTrue(record['aiReadiness']['hasSecurityTxt'])

    def test_no_fallback_unless_not_found(self):
        for route in ((500, TEXT_HEADERS, 'boom'), (403, TEXT_HEADERS, 'denied'), ConnectionResetError('reset')):
            with self.subTest(route=route):
                site = FakeSite({ORIGIN + '/.well-known/security.txt': route,
                                 ORIGIN + '/security.txt': 'Contact: mailto:sec@example.com\n'})
                record = discover_target('example.com', transport=site, now=NOW)
                self.assertNotIn(ORIGIN + '/security.txt', site.calls)
                self.assertFalse(record['securityTxt']['found'])
                self.assertEqual(record['securityTxt']['url'], ORIGIN + '/.well-known/security.txt')
                self.assertEqual(record['securityTxt']['contact'], [])

    def test_missing_security_txt(self):
        site = FakeSite({})
        security = discover_target('example.com', transport=site, now=NOW)['securityTxt']
        self.assertFalse(security['found'])
        self.assertEqual(security['httpStatus'], 404)
        self.assertEqual(security['url'], ORIGIN + '/security.txt')
        self.assertNotIn('expires', security)
        self.assertIn(ORIGIN + '/.well-known/security.txt', site.calls)
        self.assertIn(ORIGIN + '/security.txt', site.calls)


# --------------------------------------------------------------------------- ads.txt / humans.txt


class LineFileTests(OfflineTestCase):
    def test_count_lines(self):
        self.assertEqual(count_lines(ADS), 2)
        self.assertEqual(count_lines(HUMANS), 3)
        self.assertEqual(count_lines(''), 0)
        self.assertEqual(count_lines('# only\n\n   \n'), 0)

    def test_sections_in_record(self):
        record = discover_target('example.com', transport=full_site(), now=NOW)
        self.assertEqual(record['adsTxt'], {'found': True, 'httpStatus': 200, 'lineCount': 2})
        self.assertEqual(record['humansTxt'], {'found': True, 'httpStatus': 200, 'lineCount': 3})
        empty = discover_target('example.com', transport=FakeSite({}), now=NOW)
        self.assertEqual(empty['adsTxt'], {'found': False, 'httpStatus': 404, 'lineCount': 0})
        self.assertEqual(empty['humansTxt'], {'found': False, 'httpStatus': 404, 'lineCount': 0})


# --------------------------------------------------------------------------- fetch


class FetchTests(OfflineTestCase):
    def test_follows_redirects(self):
        for location, final in (('https://www.example.com/robots.txt', 'https://www.example.com/robots.txt'),
                                ('/robots-v2.txt', ORIGIN + '/robots-v2.txt')):
            with self.subTest(location=location):
                site = FakeSite({ORIGIN + '/robots.txt': (301, [('Location', location)], ''), final: ROBOTS})
                result = fetch(ORIGIN + '/robots.txt', site, 5)
                self.assertEqual(result.status, 200)
                self.assertEqual(result.url, final)
                self.assertEqual(result.redirects, 1)
                self.assertEqual(result.text, ROBOTS)
                self.assertEqual(site.calls, [ORIGIN + '/robots.txt', final])

    def test_redirect_loop(self):
        site = FakeSite({ORIGIN + '/robots.txt': (302, [('Location', '/robots.txt')], '')})
        with self.assertRaises(FetchError) as ctx:
            fetch(ORIGIN + '/robots.txt', site, 5)
        self.assertEqual(ctx.exception.category, 'too_many_redirects')
        self.assertEqual(len(site.calls), MAX_REDIRECTS + 1)

    def test_cap_text(self):
        body, truncated = cap_text('x' * (MAX_BODY_BYTES + 10))
        self.assertEqual((len(body), truncated), (MAX_BODY_BYTES, True))
        self.assertEqual(cap_text(b'abc'), ('abc', False))
        self.assertEqual(cap_text('﻿User-agent: *'), ('User-agent: *', False))
        self.assertEqual(cap_text(None), ('', False))
        body, truncated = cap_text('é' * MAX_BODY_BYTES)
        self.assertTrue(truncated)
        self.assertLessEqual(len(body.encode('utf-8')), MAX_BODY_BYTES)

    def test_error_categories(self):
        cases = [
            (BlockedURLError('nope'), 'blocked_url'),
            (TimeoutError('timed out'), 'timeout'),
            (socket.timeout('timed out'), 'timeout'),
            (ConnectionRefusedError('refused'), 'connection_error'),
            (urllib.error.URLError(socket.gaierror(-2, 'Name or service not known')), 'dns_error'),
            (urllib.error.URLError('timed out'), 'timeout'),
            (FetchError('too_many_redirects', 'loop'), 'too_many_redirects'),
            (ValueError('bad'), 'invalid_url'),
            (RuntimeError('odd'), 'error'),
        ]
        for exc, category in cases:
            with self.subTest(exc=exc):
                self.assertEqual(client.classify_error(exc), category)
                self.assertTrue(client.describe_error(exc).startswith(category + ': '))


# --------------------------------------------------------------------------- records


class DiscoverRecordTests(OfflineTestCase):
    def test_full_record(self):
        site = full_site()
        record = discover_target('example.com', transport=site, now=NOW)
        self.assertEqual(list(record), ['target', 'origin', 'status', 'aiReadiness', 'robots', 'llms', 'llmsFull',
                                        'securityTxt', 'adsTxt', 'humansTxt', 'errors', 'checkedAt'])
        self.assertEqual(record['target'], 'example.com')
        self.assertEqual(record['origin'], ORIGIN)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['errors'], {})
        self.assertEqual(record['checkedAt'], '2026-12-13T12:00:00Z')
        self.assertEqual(record['aiReadiness'], {
            'hasLlmsTxt': True, 'hasLlmsFullTxt': True, 'hasRobotsTxt': True, 'hasSitemapDirective': True,
            'hasSecurityTxt': True, 'aiCrawlerPolicy': 'partial_block'})
        self.assertEqual(site.calls, [ORIGIN + path for path in PROBE_PATHS])
        json.dumps(record)

    def test_empty_site(self):
        site = FakeSite({})
        record = discover_target('example.com', transport=site, now=NOW)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['errors'], {})
        self.assertEqual(record['aiReadiness'], {
            'hasLlmsTxt': False, 'hasLlmsFullTxt': False, 'hasRobotsTxt': False, 'hasSitemapDirective': False,
            'hasSecurityTxt': False, 'aiCrawlerPolicy': 'unspecified'})
        self.assertEqual(len(site.calls), len(PROBE_PATHS) + 1)

    def test_transport_errors_never_crash(self):
        site = FakeSite(default=ConnectionResetError('reset by peer'))
        record = discover_target('example.com', transport=site, now=NOW)
        self.assertEqual(record['status'], 'error')
        self.assertEqual(set(record['errors']), set(SECTION_KEYS))
        self.assertEqual(record['errors']['robots'], 'connection_error: reset by peer')
        self.assertEqual(record['robots']['httpStatus'], None)
        self.assertFalse(record['robots']['found'])
        self.assertFalse(record['aiReadiness']['hasRobotsTxt'])
        self.assertEqual(len(site.calls), len(PROBE_PATHS))

    def test_single_failing_file(self):
        site = full_site({ORIGIN + '/llms.txt': TimeoutError('timed out')})
        record = discover_target('example.com', transport=site, now=NOW)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(list(record['errors']), ['llms'])
        self.assertTrue(record['errors']['llms'].startswith('timeout'))
        self.assertFalse(record['llms']['found'])
        self.assertTrue(record['llmsFull']['found'])

    def test_run_discover_order_and_bounded_concurrency(self):
        site = SlowSite()
        targets = ['e.example', 'b.example', 'localhost', 'a.example', 'd.example', 'c.example']
        records = run_discover(targets, transport=site, concurrency=2, now=NOW)
        self.assertEqual([r['target'] for r in records], targets)
        self.assertEqual([r['status'] for r in records], ['ok', 'ok', 'error', 'ok', 'ok', 'ok'])
        self.assertLessEqual(site.peak, 2)
        self.assertEqual(len(run_discover(['a.example'] * 3, transport=FakeSite({}), concurrency=100)), 3)
        self.assertEqual(run_discover([]), [])

    def test_now_injection(self):
        naive = discover_target('example.com', transport=FakeSite({}), now=datetime(2026, 12, 13, 12, 0))
        self.assertEqual(naive['checkedAt'], '2026-12-13T12:00:00Z')
        records = run_discover(['example.com'], transport=FakeSite({}), now=lambda: NOW)
        self.assertEqual(records[0]['checkedAt'], '2026-12-13T12:00:00Z')
        live = discover_target('example.com', transport=FakeSite({}))
        self.assertRegex(live['checkedAt'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')


# --------------------------------------------------------------------------- SSRF


class SsrfTests(OfflineTestCase):
    def test_private_targets_are_never_fetched(self):
        transport = blocked_transport()
        records = run_discover(PRIVATE_TARGETS, transport=transport, concurrency=4, now=NOW)
        self.assertEqual(len(records), len(PRIVATE_TARGETS))
        for record in records:
            with self.subTest(target=record['target']):
                self.assertEqual(record['status'], 'error')
                self.assertTrue(record['errors']['target'].startswith('blocked_target'), record['errors'])
                self.assertIsNotNone(record['origin'])
                self.assertIsNone(record['aiReadiness'])
        transport.assert_not_called()

    def test_redirect_to_metadata_ip_is_refused(self):
        metadata = 'http://169.254.169.254/latest/meta-data/'
        site = full_site({ORIGIN + '/robots.txt': (302, [('Location', metadata)], ''),
                          ORIGIN + '/llms.txt': (301, [('location', 'http://localhost/llms.txt')], ''),
                          metadata: AssertionError('metadata must never be requested')})
        record = discover_target('example.com', transport=site, now=NOW)
        self.assertNotIn(metadata, site.calls)
        self.assertNotIn('http://localhost/llms.txt', site.calls)
        self.assertTrue(record['errors']['robots'].startswith('blocked_url'), record['errors'])
        self.assertTrue(record['errors']['llms'].startswith('blocked_url'), record['errors'])
        self.assertFalse(record['robots']['found'])
        self.assertEqual(record['status'], 'ok')
        self.assertTrue(record['securityTxt']['found'])

    def test_blocked_final_url_reported_by_transport(self):
        def transport(url, timeout):
            return 200, 'http://10.0.0.1/internal', list(TEXT_HEADERS), 'secret'

        with self.assertRaises(BlockedURLError):
            fetch(ORIGIN + '/robots.txt', transport, 5)
        record = discover_target('example.com', transport=transport, now=NOW)
        self.assertEqual(record['status'], 'error')
        self.assertTrue(all(value.startswith('blocked_url') for value in record['errors'].values()))

    def test_fetch_blocks_before_transport(self):
        transport = blocked_transport()
        for url in ('http://127.0.0.1/robots.txt', 'http://169.254.169.254/', 'ftp://example.com/robots.txt'):
            with self.subTest(url=url), self.assertRaises(BlockedURLError):
                fetch(url, transport, 5)
        transport.assert_not_called()

    def test_allow_private_network_env(self):
        os.environ[netguard.ALLOW_PRIVATE_ENV] = '1'
        site = FakeSite({'http://127.0.0.1:8000/robots.txt': 'User-agent: *\nDisallow: /\n'})
        record = discover_target('http://127.0.0.1:8000/', transport=site, now=NOW)
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['origin'], 'http://127.0.0.1:8000')
        self.assertEqual(record['aiReadiness']['aiCrawlerPolicy'], 'block_all')
        self.assertIn('http://127.0.0.1:8000/robots.txt', site.calls)
        bad = discover_target('ftp://127.0.0.1/', transport=blocked_transport(), now=NOW)
        self.assertTrue(bad['errors']['target'].startswith('invalid_target'))


# --------------------------------------------------------------------------- urllib transport


class FakeHTTPResponse:
    def __init__(self, status, body, headers=(), url='https://example.com/robots.txt'):
        self.status = status
        self.body = body
        self.url = url
        self.headers = email.message.Message()
        for name, value in headers:
            self.headers[name] = value
        self.read_sizes = []
        self.closed = False

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.body if size is None or size < 0 else self.body[:size]

    def close(self):
        self.closed = True


class DefaultTransportTests(OfflineTestCase):
    def test_reads_at_most_256_kib_and_decodes(self):
        body = 'café\n'.encode('latin-1') + b'x' * (MAX_BODY_BYTES * 2)
        resp = FakeHTTPResponse(200, body, [('Content-Type', 'text/plain; charset=iso-8859-1')])
        with mock.patch.object(client, 'ensure_public_url') as guard, \
                mock.patch('urllib.request.build_opener') as build:
            build.return_value.open.return_value = resp
            status, final_url, headers, text = client.default_transport('https://example.com/robots.txt', 7)
        guard.assert_called_once_with('https://example.com/robots.txt', resolve=True)
        self.assertEqual((status, final_url), (200, 'https://example.com/robots.txt'))
        self.assertEqual(resp.read_sizes, [MAX_BODY_BYTES])
        self.assertTrue(text.startswith('café\n'))
        self.assertEqual(len(text), MAX_BODY_BYTES)
        self.assertTrue(resp.closed)
        self.assertEqual(client.get_header(headers, 'content-type'), 'text/plain; charset=iso-8859-1')
        self.assertTrue(any(isinstance(handler, client._NoRedirect) for handler in build.call_args[0]))
        request = build.return_value.open.call_args[0][0]
        self.assertEqual(request.get_header('User-agent'), client.USER_AGENT)
        self.assertEqual(build.return_value.open.call_args[1]['timeout'], 7)

    def test_http_errors_and_redirects_are_returned(self):
        url = 'https://example.com/robots.txt'
        for status, headers, body in ((404, [], b'missing'),
                                      (301, [('Location', 'https://www.example.com/robots.txt')], b'')):
            hdrs = email.message.Message()
            for name, value in headers:
                hdrs[name] = value
            error = urllib.error.HTTPError(url, status, 'msg', hdrs, io.BytesIO(body))
            with self.subTest(status=status), mock.patch.object(client, 'ensure_public_url'), \
                    mock.patch('urllib.request.build_opener') as build:
                build.return_value.open.side_effect = error
                result = client.default_transport(url, 5)
                self.assertEqual(result[0], status)
                self.assertEqual(result[3], body.decode())
                self.assertEqual(client.get_header(result[2], 'Location'), dict(headers).get('Location', ''))

    def test_blocks_private_urls_before_any_connection(self):
        with mock.patch('urllib.request.build_opener') as build:
            for url in ('http://127.0.0.1/robots.txt', 'http://169.254.169.254/latest/meta-data/',
                        'http://localhost/llms.txt', 'file:///etc/passwd'):
                with self.subTest(url=url), self.assertRaises(BlockedURLError):
                    client.default_transport(url, 5)
        build.assert_not_called()


# --------------------------------------------------------------------------- CLI


class DiscoverCliTests(OfflineTestCase):
    def test_json_to_stdout(self):
        code, out, err = run_cli(['discover', 'example.com', '-v'], {'discover': full_site()})
        self.assertEqual(code, 0, err)
        records = json.loads(out)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['origin'], ORIGIN)
        self.assertEqual(records[0]['aiReadiness']['aiCrawlerPolicy'], 'partial_block')

    def test_targets_file_and_jsonl(self):
        site = full_site()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'targets.txt')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('# leads\nexample.com\n\nhttps://example.com/about\n   \nlocalhost\n')
            code, out, _ = run_cli(['discover', 'example.com', '--targets-file', path, '--format', 'jsonl'],
                                   {'discover': site})
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        records = [json.loads(line) for line in lines]
        self.assertEqual([r['target'] for r in records], ['example.com', 'https://example.com/about', 'localhost'])
        self.assertEqual([r['status'] for r in records], ['ok', 'ok', 'error'])
        self.assertEqual(records[1]['origin'], ORIGIN)
        self.assertTrue(records[2]['errors']['target'].startswith('blocked_target'))
        self.assertEqual(len(site.calls), 2 * len(PROBE_PATHS))
        self.assertFalse(any('localhost' in url for url in site.calls))

    def test_targets_file_from_stdin(self):
        with mock.patch.object(sys, 'stdin', io.StringIO('example.com\n# comment\n')):
            code, out, _ = run_cli(['discover', '--targets-file', '-'], {'discover': full_site()})
        self.assertEqual(code, 0)
        self.assertEqual([r['target'] for r in json.loads(out)], ['example.com'])

    def test_csv_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'nested', 'discover.csv')
            code, out, err = run_cli(['discover', 'example.com', 'localhost', '--format', 'csv', '--out', path],
                                     {'discover': full_site()})
            self.assertEqual(code, 0)
            self.assertEqual(out, '')
            self.assertIn('Wrote 2 record(s)', err)
            with open(path, encoding='utf-8', newline='') as handle:
                rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 2)
        ok, blocked = rows
        self.assertEqual(ok['status'], 'ok')
        self.assertEqual(ok['aiReadiness.aiCrawlerPolicy'], 'partial_block')
        self.assertEqual(ok['aiReadiness.hasLlmsTxt'], 'true')
        self.assertEqual(ok['robots.aiCrawlers.blocked'], 'GPTBot; CCBot')
        self.assertEqual(ok['robots.aiCrawlers.bots.GPTBot'], 'blocked')
        self.assertEqual(ok['robots.sitemaps'],
                         'https://example.com/sitemap.xml; https://example.com/news-sitemap.xml')
        self.assertEqual(ok['securityTxt.contact'], 'mailto:security@example.com; https://example.com/security')
        self.assertEqual(ok['llms.title'], 'Example Corp')
        self.assertEqual(ok['adsTxt.lineCount'], '2')
        self.assertEqual(blocked['status'], 'error')
        self.assertTrue(blocked['errors.target'].startswith('blocked_target'))
        self.assertEqual(blocked['robots.found'], '')

    def test_private_targets_via_cli(self):
        transport = blocked_transport()
        code, out, _ = run_cli(['discover'] + PRIVATE_TARGETS, {'discover': transport})
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual(len(records), len(PRIVATE_TARGETS))
        self.assertEqual({r['status'] for r in records}, {'error'})
        transport.assert_not_called()

    def test_unwritable_out_exits_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = os.path.join(tmp, 'file.txt')
            with open(blocker, 'w', encoding='utf-8'):
                pass
            code, out, err = run_cli(['discover', 'example.com', '--out', os.path.join(blocker, 'out.json')],
                                     {'discover': full_site()})
        self.assertEqual(code, 1)
        self.assertIn('cannot write output', err)

    def test_usage_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, 'missing.txt')
            for argv in (['discover'], ['discover', 'example.com', '--format', 'xml'],
                         ['discover', 'example.com', '--concurrency', '0'],
                         ['discover', 'example.com', '--timeout', 'soon'],
                         ['discover', '--targets-file', missing]):
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as ctx:
                    run_cli(argv, {'discover': blocked_transport()})
                self.assertEqual(ctx.exception.code, 2)

    def test_help(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main(['discover', '--help'])
        self.assertEqual(ctx.exception.code, 0)
        for option in ('--targets-file', '--timeout', '--concurrency', '--format', '--out', '--verbose'):
            self.assertIn(option, out.getvalue())

    def test_module_entry_point_discover_help(self):
        env = dict(os.environ, PYTHONPATH=str(SRC_DIR))
        proc = subprocess.run([sys.executable, '-m', 'web_intel', 'discover', '--help'], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('usage: web-intel discover', proc.stdout)


if __name__ == '__main__':
    unittest.main()
