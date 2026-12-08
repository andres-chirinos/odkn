# odkn.application

## Overview

Stateless use-case orchestration layer coordinating `odkn.domain` policies across injected Driven Ports (`odkn.domain.ports`) without importing concrete infrastructure adapters, CLI/MCP transports, or third-party packages.

## Interface

- **Validation & Crosswalks (`validate_bundle.py`, `crosswalk_service.py`):** `walk_concepts_workflow`, `walk_navigation_files_workflow`, `validate_bundle_workflow`, `validate_and_verify_bundle_workflow`, `iter_local_csv_distributions_workflow`, `validate_crosswalk_csv_workflow`, `validate_crosswalks_workflow`.
- **Verification, Signing, & Manifests (`verify_bundle.py`, `sign_bundle.py`, `manifest_service.py`, `bundle_verifier.py`):** `verify_bundle_workflow`, `harvest_bundle_trust_keys_workflow`, `sign_*_workflow`, `generate_manifest_workflow`, `BundleVerifierCore`.
- **Schema Index, Static Catalog Export, & Drift Profiling (`schema_index_service.py`, `catalog_export.py`, `profile_bundle.py`):** `extract_concept_contract_fields_workflow`, `resolve_variable_binding_workflow`, `synthesize_concept_schema_markdown_workflow`, `sync_schema_indexes_workflow`, `export_catalog_workflow`, `profile_bundle_workflow`.

## Invariants

- **Strict Inward Dependency:** Imports only `odkn.domain.*`, `odkn.application.*`, and the exact pure-stdlib allowlist defined for `odkn.domain`.
- **Fail-Closed Orchestration:** Maps `BundleSizeLimitError` deterministically to normative `Finding` subcodes (`ODKN-E006`, `ODKN-E007`, `ODKN-E013`, `ODKN-W014`), shares verified control-plane bytes via `OverlayBundle` on `validate(..., verify=True)`, and pre-filters `Variable` bindings before reading contract bytes.

## Side Effects

- **Delegated Exclusively to Ports:** Performs no direct OS, filesystem, lock, subprocess, or network I/O; mutations occur solely through injected `AtomicBundleWriterPort` and `SnapshotStateStorePort` instances.

## Verification

- **Unit Suite:** `cd usecases/odkn/python && PYTHONPATH=src pytest tests/unit -v`
