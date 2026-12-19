"""Zero-dependency MCP (Model Context Protocol) stdio server: ``web-intel mcp``.

Speaks JSON-RPC 2.0 over stdin/stdout so AI assistants (Claude Desktop, Cursor, Windsurf,
Cline, Hermes, ...) can call the web-intel engines as tools. Input may be newline-delimited
JSON or ``Content-Length:`` framed messages (LSP style); every response is written as one
line of JSON to stdout and flushed immediately. Logs only ever go to stderr, and while a
request is handled ``sys.stdout`` is redirected to stderr so a stray ``print`` can never
corrupt the protocol stream.

Tool failures (unknown tool, invalid arguments, an engine raising) are reported as
``tools/call`` results with ``isError: true``; protocol failures use the JSON-RPC error codes
``-32700`` (parse error), ``-32600`` (invalid request), ``-32601`` (method not found),
``-32602`` (invalid params) and ``-32603`` (internal error). The server loop never crashes on
bad input.

Besides the tools the server offers the ``b2b-intel://catalog`` resource and three
deterministic workflow prompts (``prompts/list`` / ``prompts/get``): ``company_due_diligence``,
``ai_readiness_audit`` and ``email_security_audit``.
"""
from __future__ import annotations

import contextlib
import io
import json
import logging
import re
import sys
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

from .. import __version__, cli

log = logging.getLogger(__name__)

JSONRPC_VERSION = '2.0'
PROTOCOL_VERSION = '2024-11-05'
SERVER_NAME = 'web-intel-mcp'

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
RESOURCE_NOT_FOUND = -32002

MAX_TARGETS = 500
MAX_TIMEOUT = 120
MAX_HEADER_LINES = 32
MAX_MESSAGE_BYTES = 16 * 1024 * 1024

STOREFRONT_URL = 'https://tuonili.github.io/b2b-intel/'
LLMS_TXT_URL = 'https://tuonili.github.io/b2b-intel/llms.txt'
PRO_SUITE_URL = 'https://shieldz.cash/unlock/rOb0ryXNbyiJ4EIk_SEX'
CATALOG_URI = 'b2b-intel://catalog'
CATALOG_MIME_TYPE = 'text/markdown'

Record = Dict[str, Any]
Transports = Mapping[str, Callable[..., Any]]
IntSpec = Tuple[int, int, str]  # (default, maximum, description)


class RpcError(Exception):
    """A JSON-RPC error response (``code``, ``message`` and optional ``data``)."""

    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class ToolArgumentError(ValueError):
    """Invalid ``tools/call`` arguments (reported as an ``isError`` tool result)."""


# --------------------------------------------------------------------------- tools


def _json_type(value: Any) -> str:
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'boolean'
    if isinstance(value, (int, float)):
        return 'number'
    if isinstance(value, str):
        return 'string'
    if isinstance(value, (list, tuple)):
        return 'array'
    if isinstance(value, Mapping):
        return 'object'
    return type(value).__name__


def _parse_targets(value: Any) -> List[str]:
    if value is None:
        raise ToolArgumentError("'targets' is required: a non-empty array of strings")
    if not isinstance(value, list):
        raise ToolArgumentError(f"'targets' must be an array of strings, got {_json_type(value)}")
    if not value:
        raise ToolArgumentError("'targets' must not be empty")
    targets: List[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ToolArgumentError(f'targets[{index}] must be a string, got {_json_type(item)}')
        text = item.strip()
        if not text:
            raise ToolArgumentError(f'targets[{index}] is empty')
        targets.append(text)
    targets = list(dict.fromkeys(targets))
    if len(targets) > MAX_TARGETS:
        raise ToolArgumentError(f"'targets' accepts at most {MAX_TARGETS} entries, got {len(targets)}")
    return targets


def _parse_int(key: str, value: Any, default: int, maximum: int) -> int:
    if value is None:
        return default
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or (isinstance(value, float) and not value.is_integer())):
        raise ToolArgumentError(f"'{key}' must be an integer, got {_json_type(value)}")
    number = int(value)
    if number < 1 or number > maximum:
        raise ToolArgumentError(f"'{key}' must be between 1 and {maximum}, got {number}")
    return number


class Tool:
    """One MCP tool: its JSON schema, argument validation and the ``cli.run_*`` call."""

    def __init__(self, name: str, command: str, description: str, targets_help: str,
                 ints: Mapping[str, IntSpec], run: Callable[[Dict[str, Any], Transports], List[Record]]):
        self.name = name
        self.command = command
        self.description = description
        self.targets_help = targets_help
        self.ints = dict(ints)
        self._run = run

    @property
    def argument_names(self) -> List[str]:
        return ['targets'] + list(self.ints)

    def schema(self) -> Record:
        properties: Dict[str, Any] = {
            'targets': {
                'type': 'array',
                'items': {'type': 'string', 'minLength': 1},
                'minItems': 1,
                'maxItems': MAX_TARGETS,
                'description': self.targets_help,
            },
        }
        for key, (default, maximum, description) in self.ints.items():
            properties[key] = {'type': 'integer', 'minimum': 1, 'maximum': maximum, 'default': default,
                               'description': description}
        return {
            'name': self.name,
            'description': self.description,
            'inputSchema': {
                'type': 'object',
                'properties': properties,
                'required': ['targets'],
                'additionalProperties': False,
            },
        }

    def parse_arguments(self, arguments: Any) -> Dict[str, Any]:
        if not isinstance(arguments, Mapping):
            raise ToolArgumentError(f"'arguments' must be an object, got {_json_type(arguments)}")
        unknown = sorted(str(key) for key in arguments if key not in self.argument_names)
        if unknown:
            raise ToolArgumentError(f"unknown argument(s): {', '.join(unknown)} "
                                    f"(allowed: {', '.join(self.argument_names)})")
        kwargs: Dict[str, Any] = {'targets': _parse_targets(arguments.get('targets'))}
        for key, (default, maximum, _description) in self.ints.items():
            kwargs[key] = _parse_int(key, arguments.get(key), default, maximum)
        return kwargs

    def run(self, kwargs: Dict[str, Any], transports: Transports) -> List[Record]:
        return self._run(kwargs, transports)


def _timeout() -> IntSpec:
    return 15, MAX_TIMEOUT, f'Per-request timeout in seconds (default 15, max {MAX_TIMEOUT}).'


def _concurrency(default: int, maximum: int, what: str) -> IntSpec:
    return default, maximum, f'{what} processed in parallel (default {default}, max {maximum}).'


# The runners look ``cli.run_*`` up at call time, so they stay patchable in tests.

def _run_audit(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_audit(a['targets'], timeout=a['timeout'], concurrency=a['concurrency'], transports=t)


def _run_profile(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_audit(a['targets'], timeout=a['timeout'], concurrency=a['concurrency'], transports=t,
                         include_discover=True)


def _run_discover(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_discover(a['targets'], timeout=a['timeout'], concurrency=a['concurrency'],
                            transport=t.get('discover'))


def _run_tech(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_tech(a['targets'], timeout=a['timeout'], transport=t.get('tech'))


def _run_rdap(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_rdap(a['targets'], timeout=a['timeout'], transport=t.get('rdap'))


def _run_dns(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_dns(a['targets'], timeout=a['timeout'], concurrency=a['concurrency'], transport=t.get('dns'))


def _run_sitemap(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_sitemap(a['targets'], max_results=a['max_results'], max_depth=a['max_depth'],
                           timeout=a['timeout'], transport=t.get('sitemap'))


def _run_rss(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_rss(a['targets'], max_items=a['max_items'], timeout=a['timeout'], transport=t.get('rss'))


def _run_meta(a: Dict[str, Any], t: Transports) -> List[Record]:
    return cli.run_meta(a['targets'], timeout=a['timeout'], concurrency=a['concurrency'], transport=t.get('meta'))


TOOLS: Tuple[Tool, ...] = (
    Tool('web_intel_audit', 'audit',
         'One-shot website audit: technology stack and security headers (tech), DNS records with '
         'SPF / DMARC / email-provider detection (dns) and RDAP/WHOIS registration data (rdap), merged '
         'into one record per target with status ok / partial / error.',
         'Domains or http(s) URLs, e.g. ["example.com"]. A bare domain is fetched as https://<domain>.',
         {'timeout': _timeout(), 'concurrency': _concurrency(4, cli.MAX_AUDIT_CONCURRENCY, 'Targets')},
         _run_audit),
    Tool('web_intel_discover', 'discover',
         'AI readiness and well-known site files: robots.txt rules for AI crawlers (GPTBot, ClaudeBot, '
         'CCBot, ...) and Sitemap: directives, llms.txt / llms-full.txt, security.txt (RFC 9116), ads.txt '
         'and humans.txt of every target origin.',
         'Domains or http(s) URLs; only scheme://host[:port] of a URL is probed.',
         {'timeout': _timeout(), 'concurrency': _concurrency(4, 16, 'Targets')},
         _run_discover),
    Tool('web_intel_tech', 'tech',
         'Detect the technology stack (CMS, frameworks, analytics, CDN, servers), security-header audit, '
         'social links and contact emails of websites.',
         'Website URLs or domains, e.g. ["https://example.com"].',
         {'timeout': _timeout()},
         _run_tech),
    Tool('web_intel_rdap', 'rdap',
         'RDAP/WHOIS registration data (registrar, status, nameservers, registration/expiration dates, '
         'DNSSEC) for domains, IPv4/IPv6 addresses, CIDR blocks and ASNs.',
         'Domains, URLs, IP addresses, CIDR blocks or ASNs, e.g. ["example.com", "8.8.8.8", "AS15169"].',
         {'timeout': _timeout()},
         _run_rdap),
    Tool('web_intel_dns', 'dns',
         'DNS-over-HTTPS lookups (A, AAAA, MX, TXT, NS, CNAME and _dmarc TXT) with SPF, DMARC and '
         'email-provider detection.',
         'Domains or URLs, e.g. ["example.com"].',
         {'timeout': _timeout(), 'concurrency': _concurrency(4, 16, 'Domains')},
         _run_dns),
    Tool('web_intel_sitemap', 'sitemap',
         'Extract URLs (with lastmod / changefreq / priority) from robots.txt and XML sitemaps, '
         'including sitemap indexes and gzip sitemaps.',
         'Site URLs, robots.txt URLs or sitemap URLs, e.g. ["https://example.com"].',
         {'max_results': (500, 50000, 'Maximum URL records (default 500, max 50000).'),
          'max_depth': (3, 6, 'Maximum sitemap-index nesting depth (default 3, max 6).'),
          'timeout': _timeout()},
         _run_sitemap),
    Tool('web_intel_rss', 'rss',
         'Scrape items from RSS, Atom and JSON Feed; HTML pages are searched for advertised feeds.',
         'Feed URLs or web pages that advertise a feed, e.g. ["https://blog.python.org"].',
         {'max_items': (50, 1000, 'Maximum items per feed (default 50, max 1000).'),
          'timeout': _timeout()},
         _run_rss),
    Tool('web_intel_profile', 'audit --discover',
         'Unified one-shot B2B + AI-readiness profile: everything web_intel_audit returns (technology '
         'stack and security headers, DNS with SPF / DMARC / email-provider detection, RDAP/WHOIS '
         'registration data) plus the web_intel_discover AI-readiness checks (robots.txt AI-crawler rules, '
         'llms.txt / llms-full.txt, security.txt, ads.txt, humans.txt) in a "discover" section, merged '
         'into one record per target with status ok / partial / error across all four engines.',
         'Domains or http(s) URLs, e.g. ["example.com"]. A bare domain is fetched as https://<domain>.',
         {'timeout': _timeout(), 'concurrency': _concurrency(4, cli.MAX_AUDIT_CONCURRENCY, 'Targets')},
         _run_profile),
    Tool('web_intel_meta', 'meta',
         'Structured page metadata & B2B key-page extraction: title, description, canonical URL, language, '
         'charset, robots meta, favicon, manifest URL, OpenGraph, Twitter Card, JSON-LD, headings, word '
         'count, feeds, hreflang alternates, high-signal B2B/product key pages (pricing, docs, careers, '
         'blog, changelog, status, contact, about, security, privacy, terms), social links and contact '
         'emails.',
         'Website URLs or domains, e.g. ["https://example.com"].',
         {'timeout': _timeout(), 'concurrency': _concurrency(8, 32, 'Targets')},
         _run_meta),
)
TOOLS_BY_NAME: Dict[str, Tool] = {tool.name: tool for tool in TOOLS}


# --------------------------------------------------------------------------- resources


def catalog_markdown() -> str:
    """The ``b2b-intel://catalog`` resource: free CLI tools + B2B data packs storefront."""
    tool_lines = '\n'.join(f'- `{tool.name}` (`web-intel {tool.command}`): {tool.description}' for tool in TOOLS)
    return f'''# B2B Public Intelligence catalog

## Free: web-intel-cli {__version__} (this MCP server)

Zero-dependency, pure Python standard library website intelligence. Every tool takes
`targets` (array of strings) and returns JSON records:

{tool_lines}

## B2B Public Intelligence Data Packs

Ready-to-use daily datasets (SEC Form D funded startups, US/EU/UK government tenders,
Chrome Web Store growth signals, ...):

- Storefront: {STOREFRONT_URL}
- Machine-readable index for LLMs: {LLMS_TXT_URL}

## Pro B2B Lead Enrichment & Multi-Source Automation Suite

Self-hosted `b2b-intel` daily pipeline plus pure-Python scraper engines (ATS career jobs,
SEC EDGAR, SAM.gov, UK/EU gov tenders, Chrome Web Store, currency rates, bulk downloader),
$29 USDC on Base with instant unlock: {PRO_SUITE_URL}
'''


RESOURCES: Tuple[Record, ...] = (
    {
        'uri': CATALOG_URI,
        'name': 'B2B Public Intelligence catalog',
        'description': 'Free web-intel tools plus the B2B Public Intelligence Data Packs storefront '
                       f'({STOREFRONT_URL}) and Pro Suite.',
        'mimeType': CATALOG_MIME_TYPE,
    },
)


# --------------------------------------------------------------------------- prompts


def _targets_json(value: str) -> str:
    return json.dumps({'targets': [value]}, ensure_ascii=False)


def _company_due_diligence(args: Mapping[str, str]) -> str:
    target = args['target']
    return (
        f'Run a B2B company due-diligence profile of {target}.\n\n'
        f'1. Call the `web_intel_profile` tool with {_targets_json(target)}. In one call it returns the '
        'technology stack and security headers, DNS records with SPF / DMARC / email provider, RDAP/WHOIS '
        'registration data and AI readiness (robots.txt AI-crawler rules, llms.txt, security.txt).\n'
        f'2. Read the `{CATALOG_URI}` resource to see which other web-intel tools and B2B Public '
        'Intelligence data packs can enrich this profile.\n'
        '3. Report, citing fields from the tool output: company web presence and technology stack; '
        'security headers; email security posture (SPF, DMARC, mail provider); domain registration '
        '(registrar, registration and expiration dates, DNSSEC); AI readiness and security.txt; red flags '
        'and recommended follow-ups. If the record status is "partial" or "error", say which sections '
        'failed (see its "errors" object) instead of guessing.'
    )


def _ai_readiness_audit(args: Mapping[str, str]) -> str:
    target = args['target']
    return (
        f'Audit the AI readiness of {target}.\n\n'
        f'1. Call the `web_intel_discover` tool with {_targets_json(target)} to check robots.txt rules for '
        'AI crawlers (GPTBot, ClaudeBot, CCBot, ...) and its Sitemap: directives, llms.txt / llms-full.txt, '
        'security.txt (RFC 9116), ads.txt and humans.txt.\n'
        f'2. Call the `web_intel_sitemap` tool with {_targets_json(target)} to verify that the sitemaps are '
        'discoverable and fresh (lastmod dates).\n'
        '3. Report: which AI crawlers are allowed or blocked and the overall crawler policy; whether '
        'llms.txt and llms-full.txt exist and are useful; sitemap coverage and freshness; security.txt '
        'validity and expiry; and a prioritized list of concrete fixes.'
    )


def _email_security_audit(args: Mapping[str, str]) -> str:
    domain = args['domain']
    return (
        f'Audit the email security of the domain {domain}.\n\n'
        f'1. Call the `web_intel_dns` tool with {_targets_json(domain)} to get MX, SPF, DMARC (_dmarc TXT) '
        'and the detected email provider.\n'
        f'2. Call the `web_intel_rdap` tool with {_targets_json(domain)} to get the registrar, domain '
        'status, expiration date and DNSSEC.\n'
        '3. Report: SPF presence and strictness (-all / ~all / ?all), DMARC policy (none / quarantine / '
        'reject) and reporting, MX and mail provider, DNSSEC, expiry or hijacking risk, and a prioritized '
        'list of fixes against spoofing and phishing.'
    )


class Prompt:
    """One MCP prompt: required string arguments rendered into one deterministic user message."""

    def __init__(self, name: str, description: str, arguments: Sequence[Tuple[str, str]],
                 render: Callable[[Mapping[str, str]], str]):
        self.name = name
        self.description = description
        self.arguments = tuple(arguments)
        self._render = render

    def schema(self) -> Record:
        return {
            'name': self.name,
            'description': self.description,
            'arguments': [{'name': key, 'description': help_text, 'required': True}
                          for key, help_text in self.arguments],
        }

    def parse_arguments(self, arguments: Any) -> Dict[str, str]:
        """Validate ``prompts/get`` arguments; raises ``RpcError(INVALID_PARAMS)``."""
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            raise RpcError(INVALID_PARAMS, 'Invalid params',
                           f"'arguments' must be an object, got {_json_type(arguments)}")
        allowed = [key for key, _help in self.arguments]
        unknown = sorted(str(key) for key in arguments if key not in allowed)
        if unknown:
            raise RpcError(INVALID_PARAMS, 'Invalid params',
                           f"unknown argument(s) for prompt {self.name!r}: {', '.join(unknown)} "
                           f"(allowed: {', '.join(allowed)})")
        values: Dict[str, str] = {}
        for key in allowed:
            value = arguments.get(key)
            if value is None:
                raise RpcError(INVALID_PARAMS, 'Invalid params',
                               f"prompt {self.name!r} requires the argument {key!r}")
            if not isinstance(value, str):
                raise RpcError(INVALID_PARAMS, 'Invalid params',
                               f"argument {key!r} must be a string, got {_json_type(value)}")
            text = value.strip()
            if not text:
                raise RpcError(INVALID_PARAMS, 'Invalid params', f"argument {key!r} must not be empty")
            values[key] = text
        return values

    def get(self, arguments: Any) -> Record:
        values = self.parse_arguments(arguments)
        return {
            'description': self.description,
            'messages': [{'role': 'user', 'content': {'type': 'text', 'text': self._render(values)}}],
        }


_TARGET_ARG = ('target', 'Domain or http(s) URL, e.g. "example.com".')

PROMPTS: Tuple[Prompt, ...] = (
    Prompt('company_due_diligence',
           'B2B company due diligence of a domain or URL: unified web_intel_profile (tech stack, security '
           'headers, DNS/SPF/DMARC, RDAP, AI readiness) plus the b2b-intel://catalog resource.',
           (_TARGET_ARG,), _company_due_diligence),
    Prompt('ai_readiness_audit',
           'AI-readiness audit of a domain or URL: robots.txt AI-crawler rules, llms.txt, security.txt '
           '(web_intel_discover) and sitemap coverage (web_intel_sitemap).',
           (_TARGET_ARG,), _ai_readiness_audit),
    Prompt('email_security_audit',
           'Email security audit of a domain: MX, SPF, DMARC and email provider (web_intel_dns) plus '
           'registration, expiry and DNSSEC (web_intel_rdap).',
           (('domain', 'Domain name, e.g. "example.com".'),), _email_security_audit),
)
PROMPTS_BY_NAME: Dict[str, Prompt] = {prompt.name: prompt for prompt in PROMPTS}


# --------------------------------------------------------------------------- JSON-RPC


def _error_response(request_id: Any, code: int, message: str, data: Any = None) -> Record:
    error: Record = {'code': code, 'message': message}
    if data is not None:
        error['data'] = data
    return {'jsonrpc': JSONRPC_VERSION, 'id': request_id, 'error': error}


def _tool_error(message: str) -> Record:
    return {'content': [{'type': 'text', 'text': message}], 'isError': True}


class McpServer:
    """Transport-independent MCP request handler.

    ``transports`` maps a CLI subcommand name (``tech``, ``dns``, ``rdap``, ``discover``,
    ``sitemap``, ``rss``) to a fake network transport, exactly like ``cli.main``; the audit
    tool uses the ``tech``, ``dns`` and ``rdap`` entries, the profile tool also ``discover``.
    """

    def __init__(self, transports: Optional[Transports] = None):
        self.transports: Dict[str, Callable[..., Any]] = dict(transports or {})
        self.initialized = False
        self._methods: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            'initialize': self._initialize,
            'notifications/initialized': self._notification_initialized,
            'notifications/cancelled': self._ignore,
            'ping': self._ping,
            'tools/list': self._tools_list,
            'tools/call': self._tools_call,
            'resources/list': self._resources_list,
            'resources/templates/list': self._resource_templates_list,
            'resources/read': self._resources_read,
            'prompts/list': self._prompts_list,
            'prompts/get': self._prompts_get,
        }

    # -- entry points

    def handle_raw(self, raw: Union[bytes, str, None]) -> Union[Record, List[Record], None]:
        """Handle one framed message (bytes or text); ``None`` means: send nothing."""
        if raw is None:
            return _error_response(None, PARSE_ERROR, 'Parse error', 'invalid Content-Length header')
        try:
            text = raw.decode('utf-8-sig') if isinstance(raw, bytes) else raw.lstrip('﻿')
        except UnicodeDecodeError as exc:
            return _error_response(None, PARSE_ERROR, 'Parse error', f'invalid UTF-8: {exc}')
        text = text.strip()
        if not text:
            return None
        try:
            message = json.loads(text)
        except ValueError as exc:
            log.info('mcp: parse error: %s', exc)
            return _error_response(None, PARSE_ERROR, 'Parse error', str(exc))
        if isinstance(message, list):
            if not message:
                return _error_response(None, INVALID_REQUEST, 'Invalid Request', 'empty batch')
            responses = [response for response in (self.handle_message(item) for item in message)
                         if response is not None]
            return responses or None
        return self.handle_message(message)

    def handle_message(self, message: Any) -> Optional[Record]:
        """Handle one decoded JSON-RPC message; notifications return ``None``."""
        if not isinstance(message, dict):
            return _error_response(None, INVALID_REQUEST, 'Invalid Request', 'message must be a JSON object')
        request_id = message.get('id')
        is_notification = 'id' not in message
        method = message.get('method')
        if message.get('jsonrpc') != JSONRPC_VERSION or not isinstance(method, str):
            if 'method' not in message and ('result' in message or 'error' in message):
                return None  # a response from the client: nothing to answer
            return _error_response(request_id, INVALID_REQUEST, 'Invalid Request',
                                   'expected {"jsonrpc": "2.0", "method": <string>, ...}')
        log.info('mcp: %s %s', 'notification' if is_notification else f'request id={request_id!r}', method)
        handler = self._methods.get(method)
        if handler is None:
            if is_notification:
                return None
            return _error_response(request_id, METHOD_NOT_FOUND, 'Method not found', {'method': method})
        params = message.get('params')
        if params is None:
            params = {}
        try:
            if not isinstance(params, dict):
                raise RpcError(INVALID_PARAMS, 'Invalid params', "'params' must be an object")
            result = handler(params)
        except RpcError as exc:
            if is_notification:
                return None
            return _error_response(request_id, exc.code, exc.message, exc.data)
        except Exception as exc:  # never let one request kill the server loop
            log.exception('mcp: %s failed', method)
            if is_notification:
                return None
            return _error_response(request_id, INTERNAL_ERROR, 'Internal error', f'{type(exc).__name__}: {exc}')
        if is_notification:
            return None
        return {'jsonrpc': JSONRPC_VERSION, 'id': request_id, 'result': result if result is not None else {}}

    # -- lifecycle

    def _initialize(self, params: Dict[str, Any]) -> Record:
        client = params.get('clientInfo')
        if isinstance(client, Mapping):
            log.info('mcp: client %s %s (protocol %s)', client.get('name'), client.get('version'),
                     params.get('protocolVersion'))
        return {
            'protocolVersion': PROTOCOL_VERSION,
            'capabilities': {'tools': {}, 'resources': {}, 'prompts': {}},
            'serverInfo': {'name': SERVER_NAME, 'version': __version__},
            'instructions': 'web-intel tools for public website intelligence. Every tool takes "targets" '
                            '(array of domains/URLs) and returns JSON records; per-target failures are '
                            'error records, not tool errors. web_intel_profile combines audit and '
                            'discover in one call. See resource ' + CATALOG_URI + ' and the prompts '
                            + ', '.join(PROMPTS_BY_NAME) + '.',
        }

    def _notification_initialized(self, _params: Dict[str, Any]) -> Record:
        self.initialized = True
        return {}

    def _ignore(self, _params: Dict[str, Any]) -> Record:
        return {}

    def _ping(self, _params: Dict[str, Any]) -> Record:
        return {}

    # -- tools

    def _tools_list(self, _params: Dict[str, Any]) -> Record:
        return {'tools': [tool.schema() for tool in TOOLS]}

    def _tools_call(self, params: Dict[str, Any]) -> Record:
        name = params.get('name')
        tool = TOOLS_BY_NAME.get(name) if isinstance(name, str) else None
        if tool is None:
            return _tool_error(f'Unknown tool: {name!r}. Available tools: {", ".join(TOOLS_BY_NAME)}')
        arguments = params.get('arguments')
        try:
            kwargs = tool.parse_arguments({} if arguments is None else arguments)
        except ToolArgumentError as exc:
            return _tool_error(f'Invalid arguments for {tool.name}: {exc}')
        log.info('mcp: tools/call %s (%d target(s))', tool.name, len(kwargs['targets']))
        try:
            records = tool.run(kwargs, self.transports)
        except (cli.CliError, ValueError) as exc:
            return _tool_error(f'{tool.name}: invalid input: {exc}')
        except Exception as exc:  # an engine bug must not crash the server
            log.exception('mcp: %s failed', tool.name)
            return _tool_error(f'{tool.name} failed: {type(exc).__name__}: {exc}')
        text = json.dumps(records, indent=2, ensure_ascii=False, default=str)
        return {'content': [{'type': 'text', 'text': text}], 'isError': False}

    # -- resources

    def _resources_list(self, _params: Dict[str, Any]) -> Record:
        return {'resources': [dict(resource) for resource in RESOURCES]}

    def _resource_templates_list(self, _params: Dict[str, Any]) -> Record:
        return {'resourceTemplates': []}

    def _resources_read(self, params: Dict[str, Any]) -> Record:
        uri = params.get('uri')
        if not isinstance(uri, str) or not uri:
            raise RpcError(INVALID_PARAMS, 'Invalid params', "'uri' must be a non-empty string")
        if uri != CATALOG_URI:
            raise RpcError(RESOURCE_NOT_FOUND, 'Resource not found', {'uri': uri})
        return {'contents': [{'uri': CATALOG_URI, 'mimeType': CATALOG_MIME_TYPE, 'text': catalog_markdown()}]}

    # -- prompts

    def _prompts_list(self, _params: Dict[str, Any]) -> Record:
        return {'prompts': [prompt.schema() for prompt in PROMPTS]}

    def _prompts_get(self, params: Dict[str, Any]) -> Record:
        name = params.get('name')
        if not isinstance(name, str) or not name:
            raise RpcError(INVALID_PARAMS, 'Invalid params', "'name' must be a non-empty string")
        prompt = PROMPTS_BY_NAME.get(name)
        if prompt is None:
            raise RpcError(INVALID_PARAMS, 'Invalid params',
                           {'message': f'unknown prompt: {name!r}', 'available': list(PROMPTS_BY_NAME)})
        return prompt.get(params.get('arguments'))


# --------------------------------------------------------------------------- stdio framing

_HEADER_START = re.compile(rb'^(content-length|content-type)\s*:', re.IGNORECASE)


def _to_bytes(chunk: Union[bytes, str, None]) -> bytes:
    if not chunk:
        return b''
    return chunk.encode('utf-8') if isinstance(chunk, str) else bytes(chunk)


def _reader(stream: Any) -> Any:
    buffer = getattr(stream, 'buffer', None)
    return buffer if buffer is not None else stream


def iter_messages(stream: Any) -> Iterator[Optional[bytes]]:
    """Yield raw messages from ``stream`` until EOF.

    A message is either one line of JSON or a ``Content-Length: N`` header block (other
    headers such as ``Content-Type`` are ignored) followed by a blank line and ``N`` bytes of
    body. Blank lines between messages are skipped. ``None`` is yielded for a header block
    without a usable ``Content-Length``.
    """
    reader = _reader(stream)
    while True:
        line = _to_bytes(reader.readline())
        if not line:
            return
        stripped = line.strip()
        if not stripped:
            continue
        if not _HEADER_START.match(stripped):
            yield stripped
            continue
        length: Optional[int] = None
        header = stripped
        for _ in range(MAX_HEADER_LINES):
            name, _sep, value = header.partition(b':')
            if name.strip().lower() == b'content-length':
                try:
                    length = int(value.strip())
                except ValueError:
                    length = None
            following = _to_bytes(reader.readline())
            if not following:
                return  # EOF inside the header block
            header = following.strip()
            if not header:
                break
        if length is None or length < 0 or length > MAX_MESSAGE_BYTES:
            yield None
            continue
        yield _to_bytes(reader.read(length)) if length else b''


class _Writer:
    """Write one JSON message per line and flush (binary UTF-8 when the stream allows it)."""

    def __init__(self, stream: Any):
        buffer = getattr(stream, 'buffer', None)
        if buffer is not None:
            self._stream, self._binary = buffer, True
        else:
            self._stream, self._binary = stream, not isinstance(stream, io.TextIOBase)

    def write(self, message: Any) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(',', ':'), default=str) + '\n'
        self._stream.write(data.encode('utf-8') if self._binary else data)
        self._stream.flush()


def serve(stdin: Any = None, stdout: Any = None, transports: Optional[Transports] = None,
          server: Optional[McpServer] = None) -> int:
    """Serve MCP requests from ``stdin`` to ``stdout`` until EOF; returns the exit code (0)."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    server = server or McpServer(transports)
    writer = _Writer(stdout)
    log.info('mcp: %s %s ready (protocol %s)', SERVER_NAME, __version__, PROTOCOL_VERSION)
    try:
        for raw in iter_messages(stdin):
            # Anything printed while handling a request goes to stderr, never into the protocol stream.
            with contextlib.redirect_stdout(sys.stderr):
                try:
                    response = server.handle_raw(raw)
                except Exception as exc:  # pragma: no cover - handle_raw already guards handlers
                    log.exception('mcp: unexpected failure')
                    response = _error_response(None, INTERNAL_ERROR, 'Internal error', str(exc))
            if response is not None:
                writer.write(response)
    except KeyboardInterrupt:
        pass
    except BrokenPipeError:
        log.info('mcp: client closed the pipe')
    log.info('mcp: stdin closed, exiting')
    return 0


def run_mcp_server(verbose: bool = False, transports: Optional[Transports] = None,
                   stdin: Any = None, stdout: Any = None) -> int:
    """Entry point of ``web-intel mcp``. ``verbose`` only affects logging (always to stderr)."""
    if verbose:
        log.info('mcp: verbose logging enabled')
    return serve(stdin=stdin, stdout=stdout, transports=transports)


__all__ = ['CATALOG_URI', 'PROTOCOL_VERSION', 'SERVER_NAME', 'TOOLS', 'TOOLS_BY_NAME', 'McpServer', 'RpcError',
           'Tool', 'ToolArgumentError', 'catalog_markdown', 'iter_messages', 'run_mcp_server', 'serve']
