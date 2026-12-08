# odkn.entrypoints

## Overview

Inbound (driving) transport and facade interfaces translating Click CLI commands, JSON-RPC 2.0 Model Context Protocol (MCP) stdio requests, and `ODKNClient` session calls into `odkn.application` workflows wired via `odkn._wiring`.

## Interface

- **MCP Stdio Server (`mcp_stdio.py`):** `MCPServer`, `UNIFORM_MCP_ERROR_MESSAGE`, `MCP_CONCEPT_PROFILES_MAX_BYTES`, `MCP_SCHEMA_MARKDOWN_MAX_BYTES`, `MCP_SCHEMA_MARKDOWN_MAX_FIELDS`.
- **SDK Session Client (`client.py`):** `ODKNClient` (including `export_catalog`).
- **Click CLI (`cli.py`):** `main`, `validate_cmd`, `verify_cmd`, `sign_cmd`, `pack_cmd`, `trust_group`, `trust_init_cmd`, `mcp_group`, `mcp_serve_cmd`, `check_crosswalk_cmd`, `schema_index_cmd`, `profile_cmd`, `catalog_group`, `catalog_export_cmd`.

## Invariants

- **Transport Purity:** Imports only `odkn.domain.*`, `odkn.application.*`, `odkn.entrypoints.*`, `odkn._wiring`, Python stdlib, and `click` (in `cli.py` only; zero `pyyaml`, `jsonschema`, or `cryptography` imports).
- **Session-Wide Anti-Oracle Equivalence (`ADR D16`):** `MCPServer` collapses all lookup, verification, `OSError`, and contract errors to `-32000` `UNIFORM_MCP_ERROR_MESSAGE` whenever `min_trust != "discovery"`, `bundle_restricted`, or `has_restricted_concepts` is true.

## Side Effects

- **Stdio & Process Exit:** Reads/writes `stdin`/`stdout`/`stderr` and exits via `sys.exit(0 | 1 | 2)` in CLI commands.

## Verification

- **Black-Box & Conformance Suites:** `cd usecases/odkn/python && PYTHONPATH=src pytest tests/blackbox tests/conformance -v`
