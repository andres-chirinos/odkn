# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.cli`."""

from __future__ import annotations

from .entrypoints.cli import (
    check_crosswalk_cmd,
    main,
    mcp_group,
    mcp_serve_cmd,
    pack_cmd,
    profile_cmd,
    schema_index_cmd,
    sign_cmd,
    trust_group,
    trust_init_cmd,
    validate_cmd,
    verify_cmd,
)

__all__ = [
    "check_crosswalk_cmd",
    "main",
    "mcp_group",
    "mcp_serve_cmd",
    "pack_cmd",
    "profile_cmd",
    "schema_index_cmd",
    "sign_cmd",
    "trust_group",
    "trust_init_cmd",
    "validate_cmd",
    "verify_cmd",
]
