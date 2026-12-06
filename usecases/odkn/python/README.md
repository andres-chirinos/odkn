# python

## Overview

Hatchling Python package root (`pyproject.toml`, `odkn` 0.3.0, Python >=3.11) housing the `src/odkn` reference implementation and its `pytest` test suite (`testpaths = ["tests"]`, `pythonpath = ["src"]`, CLI script entrypoint `odkn = "odkn.cli:main"`).

## Subdirectories & Boundaries

- **API_REFERENCE.md:** [./API_REFERENCE.md](./API_REFERENCE.md) — Auto-generated deterministic reference covering the `odkn` CLI, MCP stdio JSON-RPC 2.0 tools, all `88` public Python SDK exports, Hexagonal Driven Port `Protocol`s, `application/` workflows, packaged JSON Schemas, and `15` legacy shims.
- **src:** [./src/README.md](./src/README.md) — Python `src/` layout root containing the Cosmic Python hexagonal `odkn` package (`domain/`, `application/`, `adapters/`, `entrypoints/`, `_wiring.py`, and 15 `# odkn-legacy-shim` compatibility modules).
- **tests:** [./tests/README.md](./tests/README.md) — Five-partition mechanically enforced test suite (`unit/`, `property/`, `integration/`, `blackbox/`, `conformance/`, plus `fakes/`).
- **scripts:** [./scripts/README.md](./scripts/README.md) — Deterministic maintenance scripts (`generate_reference.py` with `--check` CI gate).
