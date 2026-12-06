# ODKN Python Test Suite (`tests/`)

## Overview

Five-partition mechanically enforced test architecture verifying pure domain invariants, algebraic properties, outbound infrastructure adapters, public black-box interfaces, and normative OKF/ODKN conformance suites.

## Partition Taxonomy

| Directory | Scope | Mechanical Guard | Marker |
| :--- | :--- | :--- | :--- |
| `tests/unit/` | White-box `domain/` & `application/` tests over `MemoryBundle` + `tests/fakes/`, plus AST architecture & `Protocol` checks. | Bans `tmp_path`, `subprocess`, `open()` (except `@pytest.mark.arch`), and `adapters.*`/`entrypoints.*`/shim imports. | `@pytest.mark.unit` / `@pytest.mark.arch` |
| `tests/property/` | Six deterministic **Hypothesis** algebraic invariant suites over pure `domain/` policies and `adapters.yaml_parser`. | Bans `tmp_path`, `subprocess`, `open()`, and `adapters.*` except `odkn.adapters.yaml_parser`. | `@pytest.mark.property` |
| `tests/integration/` | Concrete `adapters/` against `tmp_path`, symlinks, archives, file locks, Ed25519 keys, `_schemas/` parity, and `GLOSSARY.md` parity. | Allows `odkn.adapters.*` and `tmp_path`; bans network I/O. | `@pytest.mark.integration` |
| `tests/blackbox/` | Public SDK (`odkn.__all__`), Click CLI & `python3 -m odkn`, `MCPServer` JSON-RPC stdio anti-oracle equivalence, and `164`-symbol legacy shims. | Restricts `odkn` imports to root `odkn` (plus `odkn.cli:main` in `test_cli_commands.py` and the 15 flat shims in `test_legacy_shims.py`). | `@pytest.mark.blackbox` |
| `tests/conformance/` | Normative `conformance/suite.json`, `verify-suite.json`, `samples/lapaz_movilidad`, and `samples/presupuesto_longitudinal`. | Restricts `odkn` imports to root `odkn`. | `@pytest.mark.conformance` |

## Placement Guide ("Where Does My New Test Go?")

- **Pure domain Value Object, `StrEnum`, or `application/*_workflow` over `MemoryBundle`?** Put it in `tests/unit/`.
- **Universal algebraic law (round-trip, oracle equivalence, idempotence, semilattice)?** Put it in `tests/property/`.
- **Real OS files, symlinks, `.tar.gz`/`.zip`, file locks, PKCS#8 PEM keys, or JSON Schema files?** Put it in `tests/integration/`.
- **CLI flags/exit codes, JSON-RPC `MCPServer`, `ODKNClient`, or legacy `odkn.<module>` shims?** Put it in `tests/blackbox/`.
- **Normative JSON vector in `usecases/odkn/conformance/` or `samples/`?** Put it in `tests/conformance/`.

## Verification Commands

- **Air-gapped / minimal runtime:** `cd usecases/odkn/python && PYTHONPATH=src pytest -v`
- **Full CI property + overall branch coverage (`>= 90%`):** `cd usecases/odkn/python && ODKN_REQUIRE_HYPOTHESIS=1 HYPOTHESIS_PROFILE=ci PYTHONPATH=src pytest --cov=odkn --cov-branch --cov-fail-under=90 -v`
- **Core `domain/` + `application/` branch coverage (`>= 95%`):** `cd usecases/odkn/python && python3 -m coverage report --include="**/odkn/domain/*,**/odkn/application/*" --fail-under=95`
