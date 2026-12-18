"""Unified MCP stdio JSON-RPC 2.0 server & OpenAPI 3.1.0 spec generator."""

from __future__ import annotations

from .openapi import DEFAULT_API_VERSION, build_openapi_spec, openapi_path_count
from .server import (
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    MCP_TOOLS,
    PROTOCOL_VERSION,
    TOOL_NAMES,
    SingularityMCPServer,
    list_mcp_tools,
    main,
)

__all__ = [
    "DEFAULT_API_VERSION",
    "PROTOCOL_VERSION",
    "JSONRPC_PARSE_ERROR",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_METHOD_NOT_FOUND",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INTERNAL_ERROR",
    "MCP_TOOLS",
    "TOOL_NAMES",
    "SingularityMCPServer",
    "list_mcp_tools",
    "build_openapi_spec",
    "openapi_path_count",
    "main",
]
