# python

## Overview

Hatchling Python package root (`pyproject.toml`, `odkn` 0.3.0, Python >=3.11) housing the `src/odkn` reference implementation and its `pytest` test suite (`testpaths = ["tests"]`, `pythonpath = ["src"]`, CLI script entrypoint `odkn = "odkn.cli:main"`).

## Subdirectories & Boundaries

- **src:** [./src/README.md](./src/README.md) — Python `src/` layout root containing the Cosmic Python hexagonal `odkn` package (`domain/`, `application/`, `adapters/`, `entrypoints/`, `_wiring.py`, and 15 `# odkn-legacy-shim` compatibility modules).
- **tests:** [./tests/README.md](./tests/README.md) — Five-partition mechanically enforced test suite (`unit/`, `property/`, `integration/`, `blackbox/`, `conformance/`, plus `fakes/`).
