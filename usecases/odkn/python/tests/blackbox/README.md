# tests/blackbox

## Overview

End-to-end black-box contract tests exercising only the public `odkn` surface (`odkn.__all__`, `odkn.cli:main` / `python3 -m odkn`, `MCPServer` JSON-RPC 2.0 stdio frames, and the 15 backward-compatible flat shims).

## Interface

- `test_cli_commands.py`: Click `CliRunner` and `python3 -m odkn` subprocess tests covering exit codes `0`/`1`/`2`, `--strict`, `validate --verify`, `verify --concept|--all|--stdin`, `sign`, `pack`, `trust init` (`0o600`, `--from-bundle`), `check-crosswalk`, `schema-index`, and `profile`.
- `test_mcp_stdio.py`: JSON-RPC 2.0 stdio framing, `initialize` `restricted` flag parity, malformed line logging, multi-dataset `get_schema_markdown` under `production` (unrelated `Variable` pre-filtering + warm cache), 32 KiB profile/row truncation, and byte-identical `-32000` anti-oracle equivalence.
- `test_sdk_client.py`: Public `ODKNClient`, `BundleVerifier`, Layer 1/1.5/2/3 validation, TLP lattice, Crosswalk/Variable checks, offline drift ingestion, and Draft 2020-12 JSON Schema verification of `odkn-manifest` / `odkn-verify-result`.
- `test_legacy_shims.py`: Zero-warning import and `is`-identity verification across all `164` public definitions in the 15 flat legacy modules.

## Invariants

- AST gate (`tests/unit/test_architecture.py`) forbids importing internal `odkn.{domain,application,adapters,entrypoints,_wiring}` modules from `tests/blackbox/`.

## Verification

- Run: `PYTHONPATH=src pytest tests/blackbox -v`
