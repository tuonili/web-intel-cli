"""Offline tests for the zero-dependency MCP stdio server (``web-intel mcp``).

No test touches the network: tool calls run the real engines against the in-memory fake
transports of the other test modules, and invalid calls use transports that must never run.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from web_intel import __version__, cli, netguard
from web_intel.mcp import server as mcp
from web_intel.mcp.server import (CATALOG_URI, PROTOCOL_VERSION, SERVER_NAME, TOOLS, TOOLS_BY_NAME, McpServer,
                                  iter_messages, serve)

from test_discover import ORIGIN, full_site
from test_web_intel import (POST_URLS, blocked_transport, doh_transport, rdap_transport, rss_transport,
                            sitemap_transport, tech_transport, url_records)

SRC_DIR = Path(__file__).resolve().parents[1] / 'src'

EXPECTED_ARGUMENTS = {
    'web_intel_audit': {'targets', 'timeout', 'concurrency'},
    'web_intel_discover': {'targets', 'timeout', 'concurrency'},
    'web_intel_tech': {'targets', 'timeout'},
    'web_intel_rdap': {'targets', 'timeout'},
    'web_intel_dns': {'targets', 'timeout', 'concurrency'},
    'web_intel_sitemap': {'targets', 'max_results', 'max_depth', 'timeout'},
    'web_intel_rss': {'targets', 'max_items', 'timeout'},
    'web_intel_profile': {'targets', 'timeout', 'concurrency'},
    'web_intel_meta': {'targets', 'timeout', 'concurrency'},
}

EXPECTED_PROMPTS = {
    'company_due_diligence': 'target',
    'ai_readiness_audit': 'target',
    'email_security_audit': 'domain',
}


def rpc(method, params=None, request_id=1):
    message = {'jsonrpc': '2.0', 'id': request_id, 'method': method}
    if params is not None:
        message['params'] = params
    return message


def notification(method, params=None):
    message = {'jsonrpc': '2.0', 'method': method}
    if params is not None:
        message['params'] = params
    return message


def fake_transports():
    return {
        'tech': tech_transport(),
        'dns': doh_transport(),
        'rdap': rdap_transport(),
        'sitemap': sitemap_transport(),
        'rss': rss_transport(),
        'discover': full_site(),
        'meta': tech_transport(),
    }


def blocked_transports():
    return {name: blocked_transport() for name in ('tech', 'dns', 'rdap', 'sitemap', 'rss', 'discover', 'meta')}


def encode(messages, framed=False):
    data = b''
    for message in messages:
        body = (message if isinstance(message, str) else json.dumps(message)).encode('utf-8')
        if framed:
            data += b'Content-Length: %d\r\n\r\n' % len(body) + body
        else:
            data += body + b'\n'
    return data


def pipe(server, data):
    """Run ``serve`` over in-memory byte streams; returns (exit code, decoded response lines)."""
    out = io.BytesIO()
    with contextlib.redirect_stderr(io.StringIO()):
        code = serve(stdin=io.BytesIO(data), stdout=out, server=server)
    lines = out.getvalue().decode('utf-8').splitlines()
    return code, [json.loads(line) for line in lines]


class McpTestCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(netguard.ALLOW_PRIVATE_ENV, None)
        self.server = McpServer(fake_transports())

    def request(self, method, params=None, request_id=1):
        response = self.server.handle_message(rpc(method, params, request_id))
        self.assertEqual(response['jsonrpc'], '2.0')
        self.assertEqual(response['id'], request_id)
        return response

    def result(self, method, params=None):
        response = self.request(method, params)
        self.assertNotIn('error', response, response)
        return response['result']

    def error(self, method, params=None):
        response = self.request(method, params)
        self.assertNotIn('result', response, response)
        return response['error']

    def call(self, name, arguments=None, server=None):
        params = {'name': name}
        if arguments is not None:
            params['arguments'] = arguments
        response = (server or self.server).handle_message(rpc('tools/call', params))
        self.assertNotIn('error', response, response)
        result = response['result']
        self.assertEqual(len(result['content']), 1)
        self.assertEqual(result['content'][0]['type'], 'text')
        return result

    def records(self, name, arguments):
        result = self.call(name, arguments)
        self.assertIs(result['isError'], False, result['content'][0]['text'])
        records = json.loads(result['content'][0]['text'])
        self.assertIsInstance(records, list)
        return records

    def tool_error(self, name, arguments=None, server=None):
        result = self.call(name, arguments, server)
        self.assertIs(result['isError'], True)
        return result['content'][0]['text']


# --------------------------------------------------------------------------- lifecycle


class LifecycleTests(McpTestCase):
    def test_initialize(self):
        result = self.result('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {},
                                            'clientInfo': {'name': 'test-client', 'version': '1.0'}})
        self.assertEqual(result['protocolVersion'], PROTOCOL_VERSION)
        self.assertEqual(PROTOCOL_VERSION, '2024-11-05')
        self.assertEqual(result['capabilities'], {'tools': {}, 'resources': {}, 'prompts': {}})
        self.assertEqual(result['serverInfo'], {'name': 'web-intel-mcp', 'version': __version__})
        self.assertEqual(SERVER_NAME, 'web-intel-mcp')

    def test_initialize_without_params(self):
        self.assertEqual(self.result('initialize')['protocolVersion'], PROTOCOL_VERSION)

    def test_version_bumped(self):
        self.assertEqual(__version__, '0.7.0')

    def test_initialized_notification_has_no_response(self):
        self.assertFalse(self.server.initialized)
        self.assertIsNone(self.server.handle_message(notification('notifications/initialized')))
        self.assertTrue(self.server.initialized)

    def test_unknown_notification_is_ignored(self):
        self.assertIsNone(self.server.handle_message(notification('notifications/whatever')))
        self.assertIsNone(self.server.handle_message(notification('notifications/cancelled', {'requestId': 1})))

    def test_ping(self):
        self.assertEqual(self.result('ping'), {})

    def test_string_ids_are_echoed(self):
        response = self.server.handle_message(rpc('ping', request_id='abc-1'))
        self.assertEqual(response, {'jsonrpc': '2.0', 'id': 'abc-1', 'result': {}})

    def test_client_responses_are_ignored(self):
        self.assertIsNone(self.server.handle_message({'jsonrpc': '2.0', 'id': 5, 'result': {}}))


# --------------------------------------------------------------------------- tools/list


class ToolsListTests(McpTestCase):
    def test_lists_nine_tools_with_schemas(self):
        tools = self.result('tools/list')['tools']
        self.assertEqual([tool['name'] for tool in tools], list(EXPECTED_ARGUMENTS))
        for tool in tools:
            with self.subTest(tool=tool['name']):
                self.assertTrue(tool['description'])
                schema = tool['inputSchema']
                self.assertEqual(schema['type'], 'object')
                self.assertEqual(set(schema['properties']), EXPECTED_ARGUMENTS[tool['name']])
                self.assertEqual(schema['required'], ['targets'])
                targets = schema['properties']['targets']
                self.assertEqual(targets['type'], 'array')
                self.assertEqual(targets['items']['type'], 'string')
                self.assertEqual(targets['minItems'], 1)
                for key in EXPECTED_ARGUMENTS[tool['name']] - {'targets'}:
                    self.assertEqual(schema['properties'][key]['type'], 'integer')
                    self.assertGreaterEqual(schema['properties'][key]['default'], 1)

    def test_tools_list_is_json_serializable(self):
        json.dumps(self.result('tools/list'))

    def test_registry_matches_list(self):
        self.assertEqual(set(TOOLS_BY_NAME), set(EXPECTED_ARGUMENTS))
        self.assertEqual(len(TOOLS), 9)


# --------------------------------------------------------------------------- tools/call


class ToolsCallTests(McpTestCase):
    def test_tech(self):
        [record] = self.records('web_intel_tech', {'targets': ['https://example.com/']})
        self.assertEqual(record['status'], 'ok')

    def test_rdap(self):
        records = self.records('web_intel_rdap', {'targets': ['example.com', '8.8.8.8'], 'timeout': 5})
        by_query = {record['query']: record for record in records}
        self.assertEqual(set(by_query), {'example.com', '8.8.8.8'})
        self.assertTrue(by_query['example.com']['found'])
        self.assertTrue(by_query['8.8.8.8']['found'])

    def test_dns(self):
        records = self.records('web_intel_dns', {'targets': ['example.com'], 'concurrency': 2})
        self.assertEqual(len(records), 1)
        self.assertIsInstance(records[0], dict)

    def test_sitemap(self):
        records = self.records('web_intel_sitemap', {'targets': ['https://example.com']})
        self.assertEqual({record['url'] for record in url_records(records)}, POST_URLS)

    def test_sitemap_max_results(self):
        records = self.records('web_intel_sitemap', {'targets': ['https://example.com'], 'max_results': 2,
                                                     'max_depth': 3})
        self.assertEqual(len(url_records(records)), 2)

    def test_rss(self):
        records = self.records('web_intel_rss', {'targets': ['https://example.com/feed.xml']})
        self.assertEqual([record['title'] for record in records], ['First post', 'Second post'])

    def test_rss_max_items(self):
        records = self.records('web_intel_rss', {'targets': ['https://example.com/feed.xml'], 'max_items': 1})
        self.assertEqual(len(records), 1)

    def test_discover(self):
        records = self.records('web_intel_discover', {'targets': [ORIGIN], 'timeout': 5, 'concurrency': 1})
        self.assertEqual(len(records), 1)
        self.assertIsInstance(records[0], dict)

    def test_audit(self):
        [record] = self.records('web_intel_audit', {'targets': ['example.com']})
        self.assertIn(record['status'], ('ok', 'partial'))
        self.assertNotIn('discover', record)

    def test_meta(self):
        [record] = self.records('web_intel_meta', {'targets': ['https://example.com/']})
        self.assertEqual(record['status'], 'ok')
        self.assertEqual(record['title'], 'Example Shop')
        self.assertIn('hello@acme-widgets.io', record['emails'])
        self.assertIn('x', record['socialLinks'])

    def test_profile(self):
        [record] = self.records('web_intel_profile', {'targets': ['example.com'], 'timeout': 5, 'concurrency': 1})
        self.assertEqual(list(record), ['target', 'url', 'domain', 'status', 'tech', 'dns', 'rdap', 'discover',
                                        'errors'])
        self.assertIn(record['status'], ('ok', 'partial'))
        self.assertNotIn('discover', record['errors'])
        self.assertEqual(record['discover']['origin'], ORIGIN)
        self.assertEqual(record['discover']['status'], 'ok')
        self.assertTrue(record['discover']['aiReadiness']['hasLlmsTxt'])
        self.assertTrue(record['discover']['aiReadiness']['hasSecurityTxt'])
        self.assertEqual(record['tech']['status'], 'ok')
        self.assertTrue(record['rdap']['found'])

    def test_profile_description_mentions_ai_readiness(self):
        description = TOOLS_BY_NAME['web_intel_profile'].description
        for word in ('robots.txt', 'llms.txt', 'security.txt', 'DMARC', 'RDAP'):
            self.assertIn(word, description)

    def test_result_text_is_indented_json(self):
        result = self.call('web_intel_rss', {'targets': ['https://example.com/feed.xml']})
        text = result['content'][0]['text']
        self.assertEqual(json.loads(text), json.loads(json.dumps(json.loads(text), indent=2)))
        self.assertIn('\n  ', text)

    def test_duplicate_targets_are_deduplicated(self):
        records = self.records('web_intel_tech', {'targets': ['https://example.com/', ' https://example.com/ ']})
        self.assertEqual(len(records), 1)


class ArgumentForwardingTests(McpTestCase):
    def test_sitemap_arguments_and_transport(self):
        transports = fake_transports()
        server = McpServer(transports)
        with mock.patch.object(cli, 'run_sitemap', return_value=[{'url': 'x'}]) as run:
            result = self.call('web_intel_sitemap', {'targets': ['example.com'], 'max_results': 7, 'max_depth': 2,
                                                     'timeout': 9}, server)
        self.assertIs(result['isError'], False)
        run.assert_called_once_with(['example.com'], max_results=7, max_depth=2, timeout=9,
                                    transport=transports['sitemap'])

    def test_defaults(self):
        transports = fake_transports()
        server = McpServer(transports)
        expectations = {
            'web_intel_audit': ('run_audit', {'timeout': 15, 'concurrency': 4, 'transports': transports}),
            'web_intel_discover': ('run_discover', {'timeout': 15, 'concurrency': 4,
                                                    'transport': transports['discover']}),
            'web_intel_tech': ('run_tech', {'timeout': 15, 'transport': transports['tech']}),
            'web_intel_rdap': ('run_rdap', {'timeout': 15, 'transport': transports['rdap']}),
            'web_intel_dns': ('run_dns', {'timeout': 15, 'concurrency': 4, 'transport': transports['dns']}),
            'web_intel_sitemap': ('run_sitemap', {'max_results': 500, 'max_depth': 3, 'timeout': 15,
                                                  'transport': transports['sitemap']}),
            'web_intel_rss': ('run_rss', {'max_items': 50, 'timeout': 15, 'transport': transports['rss']}),
            'web_intel_profile': ('run_audit', {'timeout': 15, 'concurrency': 4, 'transports': transports,
                                                'include_discover': True}),
            'web_intel_meta': ('run_meta', {'timeout': 15, 'concurrency': 8, 'transport': transports['meta']}),
        }
        for name, (function, kwargs) in expectations.items():
            with self.subTest(tool=name), mock.patch.object(cli, function, return_value=[]) as run:
                result = self.call(name, {'targets': ['example.com']}, server)
                self.assertIs(result['isError'], False)
                self.assertEqual(json.loads(result['content'][0]['text']), [])
                run.assert_called_once_with(['example.com'], **kwargs)


    def test_profile_arguments(self):
        transports = fake_transports()
        server = McpServer(transports)
        with mock.patch.object(cli, 'run_audit', return_value=[{'target': 'x'}]) as run:
            result = self.call('web_intel_profile', {'targets': ['example.com', 'contoso.com'], 'timeout': 7,
                                                     'concurrency': 2}, server)
        self.assertIs(result['isError'], False)
        run.assert_called_once_with(['example.com', 'contoso.com'], timeout=7, concurrency=2,
                                    transports=transports, include_discover=True)


class ToolErrorTests(McpTestCase):
    def setUp(self):
        super().setUp()
        self.transports = blocked_transports()
        self.server = McpServer(self.transports)

    def tearDown(self):
        for transport in self.transports.values():
            transport.assert_not_called()

    def test_unknown_tool(self):
        text = self.tool_error('web_intel_nope', {'targets': ['example.com']})
        self.assertIn('Unknown tool', text)
        self.assertIn('web_intel_tech', text)

    def test_missing_name(self):
        response = self.server.handle_message(rpc('tools/call', {'arguments': {'targets': ['example.com']}}))
        self.assertIs(response['result']['isError'], True)

    def test_invalid_arguments(self):
        cases = {
            'missing targets': {},
            'empty targets': {'targets': []},
            'targets not a list': {'targets': 'example.com'},
            'non-string target': {'targets': ['example.com', 42]},
            'blank target': {'targets': ['  ']},
            'unknown argument': {'targets': ['example.com'], 'bogus': 1},
            'timeout zero': {'targets': ['example.com'], 'timeout': 0},
            'timeout too large': {'targets': ['example.com'], 'timeout': 10 ** 6},
            'timeout string': {'targets': ['example.com'], 'timeout': '5'},
            'timeout boolean': {'targets': ['example.com'], 'timeout': True},
            'timeout fraction': {'targets': ['example.com'], 'timeout': 1.5},
            'too many targets': {'targets': ['t%d.example.com' % i for i in range(mcp.MAX_TARGETS + 1)]},
        }
        for label, arguments in cases.items():
            for name in ('web_intel_tech', 'web_intel_audit'):
                with self.subTest(case=label, tool=name):
                    self.assertIn('Invalid arguments', self.tool_error(name, arguments))

    def test_missing_arguments_object(self):
        self.assertIn('targets', self.tool_error('web_intel_rss'))

    def test_arguments_not_an_object(self):
        self.assertIn('must be an object', self.tool_error('web_intel_dns', ['example.com']))

    def test_tool_specific_arguments_are_rejected_elsewhere(self):
        self.assertIn('max_items', self.tool_error('web_intel_tech', {'targets': ['example.com'], 'max_items': 3}))

    def test_engine_exception_is_reported_and_server_survives(self):
        with mock.patch.object(cli, 'run_tech', side_effect=RuntimeError('boom')), \
                contextlib.redirect_stderr(io.StringIO()):
            text = self.tool_error('web_intel_tech', {'targets': ['example.com']})
        self.assertIn('boom', text)
        self.assertEqual(self.server.handle_message(rpc('ping'))['result'], {})

    def test_engine_value_error_is_reported(self):
        with mock.patch.object(cli, 'run_rdap', side_effect=ValueError('bad query')):
            self.assertIn('bad query', self.tool_error('web_intel_rdap', {'targets': ['x']}))

    def test_params_not_an_object(self):
        response = self.server.handle_message({'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': [1]})
        self.assertEqual(response['error']['code'], -32602)


# --------------------------------------------------------------------------- protocol errors


class ProtocolErrorTests(McpTestCase):
    def test_malformed_json(self):
        response = self.server.handle_raw(b'{"jsonrpc": "2.0", "id": 1, "method": ')
        self.assertEqual(response['error']['code'], -32700)
        self.assertEqual(response['error']['message'], 'Parse error')
        self.assertIsNone(response['id'])

    def test_invalid_utf8(self):
        self.assertEqual(self.server.handle_raw(b'\xff\xfe{]')['error']['code'], -32700)

    def test_unknown_method(self):
        error = self.error('tools/frobnicate')
        self.assertEqual(error['code'], -32601)
        self.assertEqual(error['message'], 'Method not found')

    def test_invalid_request(self):
        for message in ({'id': 1, 'method': 'ping'}, {'jsonrpc': '2.0', 'id': 1, 'method': 5}, [1], 'ping'):
            with self.subTest(message=message):
                response = self.server.handle_raw(json.dumps(message))
                if isinstance(response, list):
                    [response] = response
                self.assertEqual(response['error']['code'], -32600)

    def test_empty_batch(self):
        self.assertEqual(self.server.handle_raw('[]')['error']['code'], -32600)

    def test_batch(self):
        responses = self.server.handle_raw(json.dumps([rpc('ping', request_id=1), notification('notifications/initialized'),
                                                       rpc('nope', request_id=2)]))
        self.assertEqual([r['id'] for r in responses], [1, 2])
        self.assertEqual(responses[0]['result'], {})
        self.assertEqual(responses[1]['error']['code'], -32601)

    def test_blank_input_is_ignored(self):
        self.assertIsNone(self.server.handle_raw(b'   '))

    def test_bom_is_accepted(self):
        self.assertEqual(self.server.handle_raw('﻿' + json.dumps(rpc('ping')))['result'], {})
        self.assertEqual(self.server.handle_raw(b'\xef\xbb\xbf' + json.dumps(rpc('ping')).encode())['result'], {})


# --------------------------------------------------------------------------- resources


class ResourceTests(McpTestCase):
    def test_resources_list(self):
        [resource] = self.result('resources/list')['resources']
        self.assertEqual(resource['uri'], 'b2b-intel://catalog')
        self.assertEqual(resource['mimeType'], 'text/markdown')
        self.assertTrue(resource['name'])

    def test_resources_read(self):
        [content] = self.result('resources/read', {'uri': CATALOG_URI})['contents']
        self.assertEqual(content['uri'], CATALOG_URI)
        self.assertEqual(content['mimeType'], 'text/markdown')
        text = content['text']
        for url in ('https://tuonili.github.io/b2b-intel/', 'https://tuonili.github.io/b2b-intel/llms.txt',
                    'https://shieldz.cash/unlock/rOb0ryXNbyiJ4EIk_SEX'):
            self.assertIn(url, text)
        for name in EXPECTED_ARGUMENTS:
            self.assertIn(name, text)
        self.assertIn(__version__, text)
        self.assertIn('`web_intel_profile` (`web-intel audit --discover`)', text)

    def test_resources_read_unknown_uri(self):
        self.assertEqual(self.error('resources/read', {'uri': 'b2b-intel://nope'})['code'], -32002)

    def test_resources_read_missing_uri(self):
        self.assertEqual(self.error('resources/read', {})['code'], -32602)

    def test_resource_templates_list(self):
        self.assertEqual(self.result('resources/templates/list'), {'resourceTemplates': []})


# --------------------------------------------------------------------------- prompts


class PromptTests(McpTestCase):
    def test_prompts_list(self):
        prompts = self.result('prompts/list')['prompts']
        json.dumps(prompts)
        self.assertEqual([prompt['name'] for prompt in prompts], list(EXPECTED_PROMPTS))
        for prompt in prompts:
            with self.subTest(prompt=prompt['name']):
                self.assertTrue(prompt['description'])
                [argument] = prompt['arguments']
                self.assertEqual(argument['name'], EXPECTED_PROMPTS[prompt['name']])
                self.assertIs(argument['required'], True)
                self.assertTrue(argument['description'])

    def test_prompts_get(self):
        cases = {
            'company_due_diligence': ('target', 'example.com', ('web_intel_profile', CATALOG_URI)),
            'ai_readiness_audit': ('target', 'https://example.com', ('web_intel_discover', 'web_intel_sitemap')),
            'email_security_audit': ('domain', 'example.com', ('web_intel_dns', 'web_intel_rdap')),
        }
        self.assertEqual(set(cases), set(EXPECTED_PROMPTS))
        for name, (key, value, mentions) in cases.items():
            with self.subTest(prompt=name):
                params = {'name': name, 'arguments': {key: '  ' + value + ' '}}
                result = self.result('prompts/get', params)
                self.assertTrue(result['description'])
                [message] = result['messages']
                self.assertEqual(message['role'], 'user')
                self.assertEqual(message['content']['type'], 'text')
                text = message['content']['text']
                self.assertIn(json.dumps({'targets': [value]}), text)
                for mention in mentions:
                    self.assertIn(mention, text)
                self.assertEqual(self.result('prompts/get', params), result)  # deterministic
                for tool in mentions:
                    if tool.startswith('web_intel_'):
                        self.assertIn(tool, TOOLS_BY_NAME)

    def test_prompts_get_invalid_params(self):
        bad = [
            {},
            {'name': ''},
            {'name': 42},
            {'name': None, 'arguments': {'target': 'example.com'}},
            {'name': 'no_such_prompt', 'arguments': {'target': 'example.com'}},
            {'name': 'company_due_diligence'},
            {'name': 'company_due_diligence', 'arguments': {}},
            {'name': 'company_due_diligence', 'arguments': {'target': None}},
            {'name': 'company_due_diligence', 'arguments': {'target': 42}},
            {'name': 'company_due_diligence', 'arguments': {'target': ['example.com']}},
            {'name': 'company_due_diligence', 'arguments': {'target': ''}},
            {'name': 'company_due_diligence', 'arguments': {'target': '   '}},
            {'name': 'company_due_diligence', 'arguments': ['example.com']},
            {'name': 'company_due_diligence', 'arguments': {'target': 'example.com', 'extra': 'x'}},
            {'name': 'ai_readiness_audit', 'arguments': {'domain': 'example.com'}},
            {'name': 'email_security_audit', 'arguments': {'target': 'example.com'}},
            {'name': 'email_security_audit', 'arguments': {'domain': True}},
        ]
        for params in bad:
            with self.subTest(params=params):
                error = self.error('prompts/get', params)
                self.assertEqual(error['code'], -32602)
                self.assertEqual(error['message'], 'Invalid params')
        self.assertEqual(self.error('prompts/get')['code'], -32602)
        response = self.server.handle_message(rpc('prompts/get', 'company_due_diligence'))
        self.assertEqual(response['error']['code'], -32602)

    def test_prompts_never_touch_the_network(self):
        transports = blocked_transports()
        server = McpServer(transports)
        for name, key in EXPECTED_PROMPTS.items():
            response = server.handle_message(rpc('prompts/get', {'name': name, 'arguments': {key: 'example.com'}}))
            self.assertIn('result', response)
        for transport in transports.values():
            transport.assert_not_called()


# --------------------------------------------------------------------------- stdio framing


class StdioTests(McpTestCase):
    def session(self):
        return [
            rpc('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {},
                               'clientInfo': {'name': 't', 'version': '1'}}, 1),
            notification('notifications/initialized'),
            rpc('tools/list', request_id=2),
            rpc('tools/call', {'name': 'web_intel_rss', 'arguments': {'targets': ['https://example.com/feed.xml']}}, 3),
            rpc('ping', request_id=4),
        ]

    def check_session(self, responses):
        self.assertEqual([r['id'] for r in responses], [1, 2, 3, 4])
        self.assertEqual(responses[0]['result']['serverInfo']['name'], 'web-intel-mcp')
        self.assertEqual(len(responses[1]['result']['tools']), 9)
        call = responses[2]['result']
        self.assertIs(call['isError'], False)
        self.assertEqual(len(json.loads(call['content'][0]['text'])), 2)
        self.assertEqual(responses[3]['result'], {})
        self.assertTrue(self.server.initialized)

    def test_line_delimited(self):
        code, responses = pipe(self.server, encode(self.session()))
        self.assertEqual(code, 0)
        self.check_session(responses)

    def test_content_length_framed(self):
        code, responses = pipe(self.server, encode(self.session(), framed=True))
        self.assertEqual(code, 0)
        self.check_session(responses)

    def test_content_length_with_extra_headers_and_unicode(self):
        body = json.dumps(rpc('tools/call', {'name': 'web_intel_ünknown'}, 9), ensure_ascii=False).encode('utf-8')
        data = (b'Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n'
                b'Content-Length: %d\r\n\r\n' % len(body) + body)
        _code, [response] = pipe(self.server, data)
        self.assertEqual(response['id'], 9)
        self.assertIs(response['result']['isError'], True)
        self.assertIn('ünknown', response['result']['content'][0]['text'])

    def test_mixed_framing(self):
        data = encode([rpc('ping', request_id=1)], framed=True) + encode([rpc('ping', request_id=2)])
        data += encode([rpc('ping', request_id=3)], framed=True)
        _code, responses = pipe(self.server, data)
        self.assertEqual([r['id'] for r in responses], [1, 2, 3])

    def test_bad_content_length(self):
        data = b'Content-Length: nope\r\n\r\n' + encode([rpc('ping', request_id=7)])
        _code, responses = pipe(self.server, data)
        self.assertEqual(responses[0]['error']['code'], -32700)
        self.assertEqual(responses[-1], {'jsonrpc': '2.0', 'id': 7, 'result': {}})

    def test_malformed_line_does_not_stop_the_loop(self):
        data = b'this is not json\n\n' + encode([rpc('unknown/method', request_id=2), rpc('ping', request_id=3)])
        code, responses = pipe(self.server, data)
        self.assertEqual(code, 0)
        self.assertEqual(responses[0]['error']['code'], -32700)
        self.assertEqual(responses[1]['error']['code'], -32601)
        self.assertEqual(responses[2]['result'], {})

    def test_notifications_emit_nothing(self):
        _code, responses = pipe(self.server, encode([notification('notifications/initialized')]))
        self.assertEqual(responses, [])

    def test_empty_input(self):
        self.assertEqual(pipe(self.server, b''), (0, []))

    def test_text_streams(self):
        out = io.StringIO()
        serve(stdin=io.StringIO(json.dumps(rpc('ping')) + '\n'), stdout=out, server=self.server)
        self.assertEqual(json.loads(out.getvalue()), {'jsonrpc': '2.0', 'id': 1, 'result': {}})
        self.assertTrue(out.getvalue().endswith('\n'))

    def test_iter_messages(self):
        data = b'\n{"a": 1}\nContent-Length: 8\r\n\r\n{"b": 2}\n'
        self.assertEqual(list(iter_messages(io.BytesIO(data))), [b'{"a": 1}', b'{"b": 2}'])

    def test_prints_never_reach_stdout(self):
        def noisy(*_args, **_kwargs):
            print('noise from an engine')
            return [{'ok': True}]

        out, err = io.BytesIO(), io.StringIO()
        data = encode([rpc('tools/call', {'name': 'web_intel_tech', 'arguments': {'targets': ['example.com']}})])
        with mock.patch.object(cli, 'run_tech', side_effect=noisy), contextlib.redirect_stderr(err):
            serve(stdin=io.BytesIO(data), stdout=out, server=self.server)
        [line] = out.getvalue().decode('utf-8').splitlines()
        self.assertEqual(json.loads(json.loads(line)['result']['content'][0]['text']), [{'ok': True}])
        self.assertIn('noise from an engine', err.getvalue())


# --------------------------------------------------------------------------- CLI


class CliTests(McpTestCase):
    def test_mcp_help(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(['mcp', '--help'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn('Model Context Protocol', out.getvalue())
        self.assertIn('--verbose', out.getvalue())

    def test_main_mcp_uses_stdio_and_transports(self):
        stdin = io.StringIO(encode([
            rpc('tools/call', {'name': 'web_intel_rss', 'arguments': {'targets': ['https://example.com/feed.xml']}}),
        ]).decode('utf-8'))
        stdout = io.StringIO()
        with mock.patch.object(sys, 'stdin', stdin), mock.patch.object(sys, 'stdout', stdout), \
                contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(['mcp'], transports={'rss': rss_transport()})
        self.assertEqual(code, 0)
        [line] = stdout.getvalue().splitlines()
        result = json.loads(line)['result']
        self.assertIs(result['isError'], False)
        self.assertEqual([r['title'] for r in json.loads(result['content'][0]['text'])], ['First post', 'Second post'])

    def subprocess_env(self):
        env = dict(os.environ)
        env['PYTHONPATH'] = str(SRC_DIR) + os.pathsep + env.get('PYTHONPATH', '')
        env['PYTHONIOENCODING'] = 'utf-8'
        return env

    def test_subprocess_help(self):
        proc = subprocess.run([sys.executable, '-m', 'web_intel', 'mcp', '--help'], capture_output=True,
                              text=True, env=self.subprocess_env(), timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('Model Context Protocol', proc.stdout)

    def test_subprocess_stdio_round_trip(self):
        messages = [
            rpc('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {}}, 1),
            notification('notifications/initialized'),
            rpc('tools/list', request_id=2),
            rpc('resources/read', {'uri': CATALOG_URI}, 3),
            rpc('tools/call', {'name': 'web_intel_tech', 'arguments': {'targets': []}}, 4),
            rpc('no/such/method', request_id=5),
        ]
        data = encode(messages) + b'{not json\n' + encode([rpc('ping', request_id=6)], framed=True)
        proc = subprocess.run([sys.executable, '-m', 'web_intel', 'mcp', '-v'], input=data, capture_output=True,
                              env=self.subprocess_env(), timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode('utf-8', 'replace'))
        responses = [json.loads(line) for line in proc.stdout.decode('utf-8').splitlines()]
        self.assertEqual([r.get('id') for r in responses], [1, 2, 3, 4, 5, None, 6])
        self.assertEqual(responses[0]['result']['protocolVersion'], '2024-11-05')
        self.assertEqual(len(responses[1]['result']['tools']), 9)
        self.assertIn('https://tuonili.github.io/b2b-intel/', responses[2]['result']['contents'][0]['text'])
        self.assertIs(responses[3]['result']['isError'], True)
        self.assertEqual(responses[4]['error']['code'], -32601)
        self.assertEqual(responses[5]['error']['code'], -32700)
        self.assertEqual(responses[6]['result'], {})


# --------------------------------------------------------------------------- web-intel-cli entry point

ROOT_DIR = SRC_DIR.parent


class DefaultMcpEntrypointTests(McpTestCase):
    """``web-intel-cli`` (``cli.main_default_mcp``): no arguments -> MCP stdio, otherwise ``main``."""

    def run_default(self, argv, messages, transports=None):
        stdin = io.StringIO(encode(messages).decode('utf-8'))
        stdout = io.StringIO()
        with mock.patch.object(sys, 'stdin', stdin), mock.patch.object(sys, 'stdout', stdout), \
                contextlib.redirect_stderr(io.StringIO()):
            code = cli.main_default_mcp(argv, transports=transports)
        return code, [json.loads(line) for line in stdout.getvalue().splitlines()]

    def test_no_arguments_start_the_mcp_server(self):
        code, responses = self.run_default([], [
            rpc('initialize', {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {}}, 1),
            notification('notifications/initialized'),
            rpc('tools/list', request_id=2),
            rpc('ping', request_id=3),
        ])
        self.assertEqual(code, 0)
        self.assertEqual([r['id'] for r in responses], [1, 2, 3])
        self.assertEqual(responses[0]['result']['serverInfo'], {'name': SERVER_NAME, 'version': __version__})
        self.assertEqual({t['name'] for t in responses[1]['result']['tools']}, set(EXPECTED_ARGUMENTS))
        self.assertEqual(responses[2]['result'], {})

    def test_no_arguments_pass_transports_to_the_server(self):
        code, [response] = self.run_default([], [
            rpc('tools/call', {'name': 'web_intel_rss', 'arguments': {'targets': ['https://example.com/feed.xml']}}),
        ], transports={'rss': rss_transport()})
        self.assertEqual(code, 0)
        result = response['result']
        self.assertIs(result['isError'], False)
        self.assertEqual([r['title'] for r in json.loads(result['content'][0]['text'])], ['First post', 'Second post'])

    def test_empty_input_exits_cleanly(self):
        self.assertEqual(self.run_default([], []), (0, []))

    def test_no_arguments_call_main_with_mcp(self):
        transports = {'rss': rss_transport()}
        for argv in ([], ()):
            with self.subTest(argv=argv), mock.patch.object(cli, 'main', return_value=0) as main:
                self.assertEqual(cli.main_default_mcp(argv, transports=transports), 0)
            main.assert_called_once_with(['mcp'], transports=transports)

    def test_argv_none_reads_sys_argv(self):
        with mock.patch.object(sys, 'argv', ['web-intel-cli']), \
                mock.patch.object(cli, 'main', return_value=0) as main:
            self.assertEqual(cli.main_default_mcp(), 0)
        main.assert_called_once_with(['mcp'], transports=None)
        with mock.patch.object(sys, 'argv', ['web-intel-cli', 'dns', 'example.com']), \
                mock.patch.object(cli, 'main', return_value=0) as main:
            self.assertEqual(cli.main_default_mcp(), 0)
        main.assert_called_once_with(['dns', 'example.com'], transports=None)

    def test_version_is_forwarded(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main_default_mcp(['--version'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f'web-intel {__version__}')

    def test_audit_arguments_are_forwarded(self):
        argv = ['audit', 'example.com', '--discover', '--format', 'jsonl']
        transports = fake_transports()
        with mock.patch.object(cli, 'main', return_value=0) as main:
            self.assertEqual(cli.main_default_mcp(argv, transports=transports), 0)
        main.assert_called_once_with(argv, transports=transports)

    def test_audit_runs_through_main(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main_default_mcp(['audit', 'http://127.0.0.1/'], transports=blocked_transports())
        self.assertEqual(code, 0)
        [record] = json.loads(out.getvalue())
        self.assertEqual(record['target'], 'http://127.0.0.1/')
        self.assertEqual(record['status'], 'error')
        self.assertIn('target', record['errors'])
        self.assertEqual([record[name] for name in ('tech', 'dns', 'rdap')], [None, None, None])

    def test_audit_help_is_forwarded(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main_default_mcp(['audit', '--help'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn('--discover', out.getvalue())

    def test_web_intel_main_without_arguments_still_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            cli.main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_console_scripts(self):
        pyproject = (ROOT_DIR / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('web-intel = "web_intel.cli:main"\n', pyproject)
        self.assertIn('web-intel-cli = "web_intel.cli:main_default_mcp"\n', pyproject)

    def test_subprocess_without_arguments(self):
        code = 'import sys; from web_intel.cli import main_default_mcp; sys.exit(main_default_mcp())'
        data = encode([rpc('ping', request_id=7)])
        proc = subprocess.run([sys.executable, '-c', code], input=data, capture_output=True,
                              env=CliTests.subprocess_env(self), timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode('utf-8', 'replace'))
        self.assertEqual([json.loads(line) for line in proc.stdout.decode('utf-8').splitlines()],
                         [{'jsonrpc': '2.0', 'id': 7, 'result': {}}])

    def test_mcp_smoke_script(self):
        proc = subprocess.run([sys.executable, str(ROOT_DIR / 'scripts' / 'mcp_smoke.py')], capture_output=True,
                              text=True, env=CliTests.subprocess_env(self), timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('mcp_smoke: OK', proc.stdout)
        self.assertIn('9 tools, 3 prompts, 1 resource(s)', proc.stdout)


# --------------------------------------------------------------------------- Docker

DOCKER_INSTRUCTIONS = {'ADD', 'ARG', 'CMD', 'COPY', 'ENTRYPOINT', 'ENV', 'EXPOSE', 'FROM', 'HEALTHCHECK', 'LABEL',
                       'ONBUILD', 'RUN', 'SHELL', 'STOPSIGNAL', 'USER', 'VOLUME', 'WORKDIR'}
SECRET_PATTERN = re.compile(r'(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|'
                            r'credential|ghp_[A-Za-z0-9]|AKIA[0-9A-Z]{8})')


def dockerfile_instructions(text):
    """``[(INSTRUCTION, arguments), ...]``: comments and blank lines dropped, ``\\`` continuations joined."""
    instructions, pending = [], ''
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if stripped.endswith('\\'):
            pending += stripped[:-1].strip() + ' '
            continue
        keyword, _, arguments = (pending + stripped).partition(' ')
        instructions.append((keyword, arguments.strip()))
        pending = ''
    if pending:
        raise ValueError(f'dangling line continuation: {pending!r}')
    return instructions


def dockerignore_entries():
    text = (ROOT_DIR / '.dockerignore').read_text(encoding='utf-8')
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith('#')]


class DockerfileTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT_DIR / 'Dockerfile').read_text(encoding='utf-8')
        self.instructions = dockerfile_instructions(self.text)
        self.keywords = [keyword for keyword, _ in self.instructions]

    def arguments(self, keyword):
        return [arguments for name, arguments in self.instructions if name == keyword]

    def test_files_exist(self):
        self.assertTrue((ROOT_DIR / 'Dockerfile').is_file())
        self.assertTrue((ROOT_DIR / '.dockerignore').is_file())

    def test_instructions_are_valid(self):
        self.assertTrue(self.instructions)
        for keyword, arguments in self.instructions:
            with self.subTest(instruction=keyword):
                self.assertIn(keyword, DOCKER_INSTRUCTIONS)
                self.assertEqual(keyword, keyword.upper())
                self.assertTrue(arguments)
        self.assertEqual(self.instructions[0], ('FROM', 'python:3.12-slim'))
        self.assertEqual(self.keywords.count('FROM'), 1)

    def test_environment_and_workdir(self):
        env = ' '.join(self.arguments('ENV')).split()
        self.assertIn('PYTHONDONTWRITEBYTECODE=1', env)
        self.assertIn('PYTHONUNBUFFERED=1', env)
        self.assertEqual(self.arguments('WORKDIR'), ['/app'])

    def test_copied_files_exist_and_are_not_ignored(self):
        sources = []
        for arguments in self.arguments('COPY'):
            parts = [part for part in arguments.split() if not part.startswith('--')]
            self.assertGreaterEqual(len(parts), 2, arguments)
            sources.extend(parts[:-1])
        self.assertEqual(set(sources), {'pyproject.toml', 'README.md', 'LICENSE', 'src'})
        ignored = set(dockerignore_entries())
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue((ROOT_DIR / source).exists())
                self.assertNotIn(source, ignored)
        self.assertTrue((ROOT_DIR / 'src' / 'web_intel' / '__init__.py').is_file())
        self.assertNotIn('ADD', self.keywords)

    def test_install_and_non_root_user(self):
        runs = self.arguments('RUN')
        self.assertIn('pip install --no-cache-dir --no-deps .', runs)
        self.assertTrue(any(run.startswith('useradd ') and run.split()[-1] == 'app' and '--create-home' in run
                            for run in runs), runs)
        self.assertEqual(self.arguments('USER'), ['app'])
        user_index = self.keywords.index('USER')
        last_run = max(index for index, keyword in enumerate(self.keywords) if keyword == 'RUN')
        self.assertGreater(user_index, last_run)
        self.assertGreater(self.keywords.index('RUN'), max(i for i, k in enumerate(self.keywords) if k == 'COPY'))

    def test_entrypoint_runs_the_mcp_server(self):
        self.assertEqual(self.keywords[-1], 'ENTRYPOINT')
        self.assertEqual(json.loads(self.arguments('ENTRYPOINT')[0]), ['web-intel', 'mcp'])
        self.assertNotIn('CMD', self.keywords)
        pyproject = (ROOT_DIR / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('web-intel = "web_intel.cli:main"', pyproject)

    def test_no_hardcoded_secrets(self):
        self.assertIsNone(SECRET_PATTERN.search(self.text))
        self.assertNotIn('ARG', self.keywords)

    def test_dockerignore(self):
        entries = dockerignore_entries()
        for required in ('.git', 'tests', '__pycache__', '*.pyc', '.github', '.pytest_cache'):
            with self.subTest(entry=required):
                self.assertIn(required, entries)
        self.assertEqual(len(entries), len(set(entries)))


if __name__ == '__main__':
    unittest.main()
