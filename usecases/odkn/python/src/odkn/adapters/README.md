# odkn.adapters

## Overview

Outbound (driven) infrastructure implementations of `odkn.domain.ports`, encapsulating POSIX/Windows filesystem confinement, `.tar.gz`/`.zip` archive extraction, YAML 1.2 Core Schema parsing, Draft 2020-12 JSON Schema validation, Ed25519 DSSE cryptography, cross-platform file-lock snapshot state persistence, and `git` revision probing.

## Interface

- **Filesystem & Archives (`fs_bundle.py`):** `BundleFS` (including `open_bounded_stream(..., compute_full_sha256=True)`), `AtomicFileSystemWriter`, `stage_and_replace_export_dir`, `write_host_file_atomic`, `open_bundle`, `pack_archive_tar_gz`.
- **YAML 1.2 Core & JSON Schema (`yaml_parser.py`, `jsonschema_validator.py`):** `parse_document`, `load_trust_config_yaml`, `dump_trust_config_yaml`, `parse_contract_bytes`, `SCHEMA_NAMES` (including `odkn-catalog-export`), `default_schema_dir`, `load_schema_doc`, `load_validator`, `load_default_validator`, `load_def_validator`.
- **Crypto, Providers, State, & Git (`crypto_ed25519.py`, `provider_registry.py`, `snapshot_state.py`, `git_probe.py`):** `LocalPubKeyProvider`, `ed25519_key_id`, `load_ed25519_private_key_pem`, `ed25519_public_pem_to_kid`, `ProviderRegistry`, `FileLockSnapshotStateStore`, `GitSubprocessRevisionProbe`.
- **Contracts & CSV Profiling (`contract_adapters.py`, `csv_profiler.py`):** `FrictionlessContractAdapter`, `ODCSContractAdapter`, `OpenAPIContractAdapter`, `default_contract_registry`, `CSVDistributionProfiler`, `default_profiler_registry`.

## Invariants

- **Byte-Ceiling Matrix:** `4 MiB` control-plane `.md`/JSON/YAML and contracts; `10 MiB` Crosswalk CSVs, deprecated assets, and verified-asset defaults; `256 KiB` / `16 KiB` drift files and heartbeats; `50 MiB` / `2,000` files on archives; chunked streaming on active distributions and `.tar.gz` packaging.
- **Boundary Confinement:** Zero imports from `odkn.application`, `odkn.entrypoints`, `odkn._wiring`, or root `odkn`.

## Side Effects

- **Local Offline I/O Only:** Reads/writes confined bundle paths, acquires local file locks (`fcntl` on POSIX, `msvcrt` byte-0 lock on Windows), and invokes local `git` read-only status/revision commands; zero network calls.

## Verification

- **Integration & YAML Property Suites:** `cd usecases/odkn/python && PYTHONPATH=src pytest tests/integration tests/property/test_prop_paths_and_yaml.py -v`
