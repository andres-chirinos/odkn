# tests/property

## Overview

Deterministic algebraic property-based test suites powered by **Hypothesis** over pure `odkn.domain` invariants and the in-memory `odkn.adapters.yaml_parser` YAML 1.2 Core Schema loader.

## Interface

- `test_prop_crosswalk_intervals.py`: $O(N \log N)$ `Decimal` sweep-line weight conservation & non-overlap vs. brute-force oracle + permutation invariance.
- `test_prop_schema_markdown.py`: GFM table sanitization, IPI post-condition, and `## Schema Index` splicing algebra (idempotence, absorption, fenced-code immunity).
- `test_prop_paths_and_yaml.py`: `BundleRelPath` root confinement, `Timestamp` RFC 3339 round-trips, and YAML 1.2 Core Schema scalar preservation.
- `test_prop_dsse_and_rollback.py`: DSSE PAE framing injectivity and `RuleBasedStateMachine` over monotonic anti-rollback snapshot state transitions.
- `test_prop_shedding_and_truncation.py`: Progressive 16 KiB `observed_profile` shedding and 32 KiB MCP GFM row/profile truncation invariants.
- `test_prop_tlp_and_findings.py`: `SecurityClassification.join()` semilattice laws (associative, commutative, idempotent) and `sort_findings()` permutation invariance.
- `test_prop_catalog_anti_oracle.py`: Static catalog size-bounded packing determinism/bounds, CSV formula neutralization preserving negative `float64` coordinates, Markdown fenced-block immunity/idempotence, and DCAT-AP 3 `access_rights` invariants.

## Invariants

- Zero `tmp_path`, zero subprocesses, and zero disk writes (`.hypothesis/` database disabled via `database=None`; `hypothesis` `charmap` kept in memory).
- AST gate (`tests/unit/test_architecture.py`) restricts `odkn` imports to `odkn.domain.*` and `odkn.adapters.yaml_parser`.
- Air-gapped environments without `hypothesis` skip collection cleanly unless `ODKN_REQUIRE_HYPOTHESIS=1` is set (which fails closed in CI).

## Verification

- CI run: `ODKN_REQUIRE_HYPOTHESIS=1 HYPOTHESIS_PROFILE=ci PYTHONPATH=src pytest tests/property -v`
