# Unit & Architectural Fitness Tests (`tests/unit/`)

## Overview

Sub-second white-box tests exercising `odkn.domain` Value Objects, `StrEnum`s, and policies, `odkn.application` port-injected workflows over `MemoryBundle` + `tests/fakes/`, `Protocol` signature conformance, and AST layer-import boundaries.

## Interface

- **`test_architecture.py` (`@pytest.mark.arch`):** Static AST layer/allowlist/forbidden-call gate, `Protocol` `inspect.signature` compatibility check, `164`-symbol `LEGACY_SHIM_MANIFEST` check, and `93`-symbol `odkn.__all__` parity check.
- **`test_value_objects.py`:** `ConceptId`, `BundleRelPath`, `Sha256Digest`, `Timestamp`, `HalfOpenInterval`, `SecurityClassification`, `12` `StrEnum`s, and IPI/PII/Luhn scanners.
- **`test_trust_policies.py`:** Exhaustive 384-state trust-profile truth tables, authority inversion, custodian prefixes, `SPEC.md` §5.2/§5.3/§5.5 freshness, and TLP upward-reference rules.
- **`test_application_workflows.py`:** Port-injected validation, single-pass `OverlayBundle` verification, `BundleVerifierCore`, pre-filtered schema synthesis, Crosswalk validation, and drift profiling.
- **`test_catalog_export.py`:** Pure static catalog domain rules (Dataspace taxonomy, link scrubbing, packing, CSV/NDJSON/DCAT-AP 3/llms formatters) and port-injected `export_catalog_workflow` unit & Hypothesis anti-oracle tests.

## Invariants

- **Zero Disk & Subprocess I/O:** `conftest.py` forbids `tmp_path`, `tmp_path_factory`, `builtins.open`, `io.open`, and `Path.open` across all non-`@pytest.mark.arch` unit tests.
- **Strict Import Isolation:** Unit tests import only `odkn.domain.*`, `odkn.application.*`, and `tests.fakes.*` (except `test_architecture.py`, which inspects full package boundaries).

## Side Effects

- **None:** Pure in-memory execution (`< 0.5 s`).

## Verification

- **Run:** `cd usecases/odkn/python && PYTHONPATH=src pytest tests/unit -v`
