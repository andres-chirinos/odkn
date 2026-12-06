# tests/conformance

## Overview

Normative language-independent conformance runner executing `usecases/odkn/conformance/suite.json`, `usecases/odkn/conformance/verify-suite.json`, and the reference sample bundles (`lapaz_movilidad` and `presupuesto_longitudinal`) strictly through public root `odkn` entrypoints.

## Interface

- `test_conformance_suites.py`: Parametrized runners for `suite.json`, `verify-suite.json`, and reference sample bundles.

## Invariants

- Auto-marked `@pytest.mark.conformance`; AST gate restricts `odkn` imports strictly to root `odkn`.
- Zero network sockets (`conftest.py`).

## Verification

- Run: `PYTHONPATH=src pytest -m conformance -v`
