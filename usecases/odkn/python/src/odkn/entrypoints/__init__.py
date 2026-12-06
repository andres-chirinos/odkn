"""Inbound (driving) entrypoints for ODKN (`ODKNClient`, `MCPServer`, and Click `cli`)."""

from __future__ import annotations

from .client import ODKNClient
from .mcp_stdio import (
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
    "ODKNClient",
    "UNIFORM_MCP_ERROR_MESSAGE",
]
