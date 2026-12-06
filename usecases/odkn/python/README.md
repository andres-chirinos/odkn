# python

## Overview

Hatchling Python package root (`pyproject.toml`, `odkn` 0.5.0, Python >=3.11) housing the `src/odkn` hexagonal reference implementation and its 5-partition `pytest` test suite (`testpaths = ["tests"]`, `pythonpath = ["src", "."]`, CLI script entrypoint `odkn = "odkn.cli:main"`).

## Subdirectories & Reference

- **API_REFERENCE.md:** [./API_REFERENCE.md](./API_REFERENCE.md) — Auto-generated deterministic reference covering the `odkn` CLI, MCP stdio JSON-RPC 2.0 tools, public Python SDK exports, Hexagonal Driven Port `Protocol`s, `application/` workflows, packaged JSON Schemas, and legacy compatibility shims.
- **src:** [./src/README.md](./src/README.md) — Python `src/` layout root containing the Cosmic Python hexagonal `odkn` package (`domain/`, `application/`, `adapters/`, `entrypoints/`, `_wiring.py`, and `# odkn-legacy-shim` compatibility modules).
- **tests:** [./tests/README.md](./tests/README.md) — Five-partition mechanically enforced test suite (`unit/`, `property/`, `integration/`, `blackbox/`, `conformance/`, plus `fakes/`).
- **scripts:** [./scripts/README.md](./scripts/README.md) — Deterministic maintenance and worktree scripts (`generate_reference.py` and `agent_worktree.py`).
