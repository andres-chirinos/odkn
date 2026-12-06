# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.mcp_server`."""

from __future__ import annotations

from .entrypoints.mcp_stdio import (
    MCP_CONCEPT_PROFILES_MAX_BYTES,
    MCP_SCHEMA_MARKDOWN_MAX_BYTES,
    MCP_SCHEMA_MARKDOWN_MAX_FIELDS,
    UNIFORM_MCP_ERROR_MESSAGE,
    MCPServer,
)

__all__ = [
    "MCPServer",
    "MCP_CONCEPT_PROFILES_MAX_BYTES",
    "MCP_SCHEMA_MARKDOWN_MAX_BYTES",
    "MCP_SCHEMA_MARKDOWN_MAX_FIELDS",
    "UNIFORM_MCP_ERROR_MESSAGE",
]
