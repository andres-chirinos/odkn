# Developer & Documentation Scripts (`scripts/`)

## Overview

Deterministic maintenance scripts for the `odkn` Python package (`usecases/odkn/python/`). All scripts use only the Python standard library and the local `src/odkn` package, requiring zero external documentation dependencies.

## Scripts

- **generate_reference.py:** Introspects the live Click CLI (`odkn.entrypoints.cli`), `MCPServer` JSON-RPC 2.0 surface (`odkn.entrypoints.mcp_stdio`), all `88` root SDK exports (`odkn.__all__`), hexagonal Driven Port `Protocol`s (`odkn.domain.ports`), port-injected `odkn.application` workflows, packaged JSON Schemas (`odkn._schemas`), and the `15` legacy flat-module shims to emit [`API_REFERENCE.md`](../API_REFERENCE.md).

## Usage

- **Regenerate `API_REFERENCE.md`:** `cd usecases/odkn/python && PYTHONPATH=src python3 scripts/generate_reference.py`
- **Verify zero drift in CI:** `cd usecases/odkn/python && PYTHONPATH=src python3 scripts/generate_reference.py --check`
