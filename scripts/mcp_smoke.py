#!/usr/bin/env python3
"""Offline stdio smoke test of the web-intel MCP server (Python 3.9+ standard library only).

Usage::

    python3 scripts/mcp_smoke.py                  # spawns: python -m web_intel mcp  (PYTHONPATH=src)
    python3 scripts/mcp_smoke.py web-intel-cli    # spawns an installed command instead

One MCP session is sent over stdin (``initialize``, ``notifications/initialized``, ``tools/list``,
``prompts/list``, ``resources/list``, ``ping``), then stdin is closed. The script checks that stdout
carries only clean JSON-RPC 2.0 responses (one per request, none for the notification, no errors),
that all 9 tools, all 3 prompts and the ``b2b-intel://catalog`` resource are listed, and that the
server exits with code 0 on EOF. No tool is called, so nothing touches the network.
Exit code: 0 on success, 1 on failure.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'src'
TIMEOUT_SECS = 60
PROTOCOL_VERSION = '2024-11-05'

EXPECTED_TOOLS = (
    'web_intel_audit',
    'web_intel_discover',
    'web_intel_tech',
    'web_intel_rdap',
    'web_intel_dns',
    'web_intel_sitemap',
    'web_intel_rss',
    'web_intel_profile',
    'web_intel_meta',
)
EXPECTED_PROMPTS = ('company_due_diligence', 'ai_readiness_audit', 'email_security_audit')
EXPECTED_RESOURCES = ('b2b-intel://catalog',)

SESSION: List[Dict[str, Any]] = [
    {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
     'params': {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {},
                'clientInfo': {'name': 'mcp_smoke', 'version': '1'}}},
    {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
    {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
    {'jsonrpc': '2.0', 'id': 3, 'method': 'prompts/list'},
    {'jsonrpc': '2.0', 'id': 4, 'method': 'resources/list'},
    {'jsonrpc': '2.0', 'id': 5, 'method': 'ping'},
]


class SmokeError(Exception):
    """A failed smoke-test check."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeError(message)


def server_command(argv: Sequence[str]) -> List[str]:
    return list(argv) if argv else [sys.executable, '-m', 'web_intel', 'mcp']


def server_env() -> Dict[str, str]:
    env = dict(os.environ)
    existing = env.get('PYTHONPATH')
    env['PYTHONPATH'] = str(SRC) + (os.pathsep + existing if existing else '')
    env['PYTHONIOENCODING'] = 'utf-8'
    return env


def parse_responses(stdout: bytes) -> Dict[int, Dict[str, Any]]:
    """Every stdout line must be one JSON-RPC 2.0 success response; returns them keyed by id."""
    try:
        text = stdout.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise SmokeError(f'stdout is not UTF-8: {exc}') from None
    responses: Dict[int, Dict[str, Any]] = {}
    order: List[Any] = []
    for number, line in enumerate(text.splitlines(), 1):
        try:
            message = json.loads(line)
        except ValueError:
            raise SmokeError(f'stdout line {number} is not JSON: {line!r}') from None
        check(isinstance(message, dict), f'stdout line {number} is not a JSON object: {line!r}')
        check(message.get('jsonrpc') == '2.0', f'line {number}: missing "jsonrpc": "2.0": {line!r}')
        check('error' not in message, f'line {number}: JSON-RPC error: {message.get("error")!r}')
        check('result' in message, f'line {number}: response without "result": {line!r}')
        order.append(message.get('id'))
        responses[message.get('id')] = message
    expected_ids = [m['id'] for m in SESSION if 'id' in m]
    check(order == expected_ids, f'response ids {order!r} != expected {expected_ids!r}')
    return responses


def names(items: Any, key: str, what: str) -> List[str]:
    check(isinstance(items, list), f'{what} is not a list: {items!r}')
    for item in items:
        check(isinstance(item, dict) and isinstance(item.get(key), str), f'bad {what} entry: {item!r}')
    return [item[key] for item in items]


def run(argv: Sequence[str]) -> str:
    command = server_command(argv)
    payload = ''.join(json.dumps(message) + '\n' for message in SESSION).encode('utf-8')
    try:
        proc = subprocess.run(command, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=server_env(), cwd=str(ROOT), timeout=TIMEOUT_SECS)
    except FileNotFoundError:
        raise SmokeError(f'command not found: {command[0]}') from None
    except subprocess.TimeoutExpired:
        raise SmokeError(f'server did not exit within {TIMEOUT_SECS}s after stdin EOF') from None
    stderr = proc.stderr.decode('utf-8', 'replace').strip()
    check(proc.returncode == 0, f'exit code {proc.returncode} (expected 0); stderr: {stderr}')
    responses = parse_responses(proc.stdout)

    init = responses[1]['result']
    check(init.get('protocolVersion') == PROTOCOL_VERSION, f'unexpected protocolVersion: {init!r}')
    server_info = init.get('serverInfo') or {}
    check(server_info.get('name') == 'web-intel-mcp', f'unexpected serverInfo: {server_info!r}')
    check(isinstance(server_info.get('version'), str) and server_info['version'],
          f'serverInfo without version: {server_info!r}')
    capabilities = init.get('capabilities')
    check(isinstance(capabilities, dict), f'capabilities is not an object: {capabilities!r}')
    for capability in ('tools', 'prompts', 'resources'):
        check(capability in capabilities, f'capability {capability!r} not advertised: {capabilities!r}')

    tools = responses[2]['result'].get('tools')
    tool_names = names(tools, 'name', 'tools')
    missing = [name for name in EXPECTED_TOOLS if name not in tool_names]
    check(not missing, f'missing tools: {missing!r} (got {tool_names!r})')
    check(len(tool_names) == len(EXPECTED_TOOLS), f'expected {len(EXPECTED_TOOLS)} tools, got {tool_names!r}')
    for tool in tools:
        schema = tool.get('inputSchema')
        check(isinstance(schema, dict) and schema.get('type') == 'object',
              f'tool {tool["name"]!r} has no object inputSchema')

    prompt_names = names(responses[3]['result'].get('prompts'), 'name', 'prompts')
    missing = [name for name in EXPECTED_PROMPTS if name not in prompt_names]
    check(not missing, f'missing prompts: {missing!r} (got {prompt_names!r})')

    resource_uris = names(responses[4]['result'].get('resources'), 'uri', 'resources')
    missing = [uri for uri in EXPECTED_RESOURCES if uri not in resource_uris]
    check(not missing, f'missing resources: {missing!r} (got {resource_uris!r})')

    check(responses[5]['result'] == {}, f'ping result is not {{}}: {responses[5]["result"]!r}')
    return (f'{server_info["name"]} {server_info["version"]}: {len(tool_names)} tools, '
            f'{len(prompt_names)} prompts, {len(resource_uris)} resource(s), ping ok, exit 0')


def main(argv: Sequence[str]) -> int:
    try:
        summary = run(argv)
    except SmokeError as exc:
        sys.stderr.write(f'mcp_smoke: FAIL: {exc}\n')
        return 1
    sys.stdout.write(f'mcp_smoke: OK ({summary})\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
