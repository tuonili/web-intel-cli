"""Zero-dependency MCP (Model Context Protocol) stdio server for web-intel-cli: ``web-intel mcp``."""
from .server import (CATALOG_URI, PROTOCOL_VERSION, SERVER_NAME, TOOLS, TOOLS_BY_NAME, McpServer, iter_messages,
                     run_mcp_server, serve)

__all__ = [
    'CATALOG_URI',
    'PROTOCOL_VERSION',
    'SERVER_NAME',
    'TOOLS',
    'TOOLS_BY_NAME',
    'McpServer',
    'iter_messages',
    'run_mcp_server',
    'serve',
]
