# odkn

## Overview

Native Python 3.11+ SDK, Draft 2020-12 JSON Schema validator, offline Ed25519 DSSE v1.0 signer/verifier, fail-closed `BundleVerifier`, `.tar.gz` packager, offline JSON-RPC 2.0 MCP stdio server, and Click CLI (`odkn`) implementing the Open Data Knowledge Network (`ODKN v0.3`–`v0.4.1`) profile over Open Knowledge Format (`OKF v0.3`).

The package is structured as a **Hexagonal (Ports & Adapters)** + **Tactical Domain-Driven Design (DDD)** architecture:

- `domain/` (`src/odkn/domain/`): Pure-stdlib domain models, `12` Ubiquitous Language `StrEnum`s, `6` frozen Value Objects (`ConceptId`, `BundleRelPath`, `Sha256Digest`, `Timestamp`, `HalfOpenInterval`, `SecurityClassification`), `MemoryBundle`/`OverlayBundle`, stateless domain policies, and `8` `typing.Protocol` driven ports (`domain/ports.py`).
- `application/` (`src/odkn/application/`): Stateless port-injected workflows (`validate_bundle`, `verify_bundle`, `bundle_verifier`, `sign_bundle`, `manifest_service`, `crosswalk_service`, `schema_index_service`, `profile_bundle`) with zero OS/third-party imports.
- `adapters/` (`src/odkn/adapters/`): Concrete outbound infrastructure (`BundleFS`, `AtomicFileSystemWriter`, YAML 1.2 Core Schema `_HardenedYAMLLoader`, `Draft202012Validator`, Ed25519 DSSE + PEM loaders, `ProviderRegistry`, cross-platform `FileLockSnapshotStateStore`, `GitSubprocessRevisionProbe`, Frictionless/ODCS/OpenAPI contract adapters, and streaming `CSVDistributionProfiler`).
- `entrypoints/` (`src/odkn/entrypoints/`): Driving interfaces (`ODKNClient`, `MCPServer`, and Click `cli`).
- `_wiring.py` (`src/odkn/_wiring.py`): Acyclic downward Composition Root binding default adapters into pure workflows.
- Backward-compatible flat shims (`models.py`, `tlp.py`, `okf.py`, `schemas.py`, `providers.py`, `attestation.py`, `validator.py`, `verifier.py`, `packager.py`, `contracts.py`, `crosswalk.py`, `profiler.py`, `mcp_server.py`, `client.py`, `cli.py`): Zero-logic re-export shims preserving `is` object identity for all `164` baseline public submodule definitions.

## Interface

- Public package exports (`__init__.py:__all__`, `93` symbols): `68` preserved v0.4.1 exports plus `6` Value Objects, `12` `StrEnum`s, `VerifiedConceptView`, `BundleSizeLimitError`, and `5` static catalog compiler exports (`CATALOG_FORMAT_VERSION`, `CatalogExportError`, `CatalogExportOptions`, `CatalogExportReport`, `export_catalog_dirs`).
- Canonical extension & test-injection seams (prefer over monkeypatching legacy flat shims):
  - Custom cryptographic providers: pass `providers: ProviderLookupPort | Mapping[str, VerificationProvider]` to `ODKNClient`, `BundleVerifier`, `MCPServer`, or `VerifyOptions`.
  - Custom contract adapters / distribution profilers: register on `ContractAdapterRegistry` or `ProfilerRegistry`.
  - Schema overrides & deterministic evaluation clocks: pass `ValidationOptions`, `VerifyOptions(now=...)`, or `BundleVerifier(..., now=...)`.

## Invariants

- All bundle reads and path resolutions stay strictly confined to bundle root; `..`, whitespace/backslashes, and escaping symlinks are rejected (`domain/value_objects.py:BundleRelPath`, `adapters/fs_bundle.py:BundleFS`).
- `ReadableBundlePort.read_verified_blob` opens regular files with `O_NOFOLLOW`, verifies `S_ISREG` and `<= 4 MiB` on the open descriptor, and returns `(raw_bytes, sha256_hex)` in one pass; `validate_and_verify_bundle` reuses verified control-plane bytes via `OverlayBundle` without re-reading disk.
- YAML parsing across frontmatter, data contracts, and `trust_providers.yaml` enforces the **YAML 1.2.2 §10.3.2 Core Schema** (zero aliases, zero duplicate keys, depth `<= 32`, `<= 10,000` nodes), emitting `ODKN-W007` on plain-style YAML 1.1 divergent mapping keys (`adapters/yaml_parser.py`).
- Authority inversion (`domain/trust_policy.py`, `application/verify_bundle.py`): `entity_type`, `trusted_by_node`, role scoping, and `custodians` prefix authority derive exclusively from local `NodeTrustConfig`.
- `MCPServer` (`entrypoints/mcp_stdio.py`) enforces session-wide anti-oracle masking (`-32000` `UNIFORM_MCP_ERROR_MESSAGE`) whenever `min_trust != "discovery"`, `bundle_restricted`, or `verifier.has_restricted_concepts` is true, pre-filters `Variable` concepts by resolved contract path before reading bytes, and caches extracted contract schemas by `(contract_path, sha256)`.

## Side Effects

- Confined exclusively to `adapters/` and `entrypoints/`: atomic `.sig.json`, `variables/index.md`, `.odkn/drift/`, and `0o600` `trust_providers.yaml` writes (`adapters/fs_bundle.py`), cross-platform file locks (`adapters/snapshot_state.py`), offline `git` HEAD probing (`adapters/git_probe.py`), and CLI/MCP stdio I/O (`entrypoints/`). `domain/` and `application/` perform zero I/O, lock, or subprocess operations.

## Verification

- Air-gapped / fast test suite: `PYTHONPATH=src pytest -v`
- Full CI property + branch-coverage gate (`>= 90%` overall, `>= 95%` `domain/`+`application/`):
  - `ODKN_REQUIRE_HYPOTHESIS=1 HYPOTHESIS_PROFILE=ci PYTHONPATH=src pytest --cov=odkn --cov-branch --cov-fail-under=90 -v`
  - `python3 -m coverage report --include="*odkn/domain/*,*odkn/application/*" --fail-under=95`
- Lint check: `ruff check src tests`
