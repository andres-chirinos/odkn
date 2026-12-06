# tests/integration

## Overview

Integration tests verifying concrete outbound adapters in `odkn.adapters` against real `tmp_path` directories, POSIX symlinks, `.tar.gz`/`.zip` archives, cross-platform file locks, Ed25519 PKCS#8 keys, Draft 2020-12 JSON Schemas, and repository documentation (`GLOSSARY.md`, `METHODOLOGY.md`).

## Interface

- `test_port_contracts.py`: Behavioral equivalence contract tests between in-memory fakes (`MemoryBundle`, `InMemorySnapshotStateStore`) and real OS adapters (`BundleFS`, `FileLockSnapshotStateStore`).
- `test_fs_and_archives.py`: Symlink escape/`ELOOP` confinement, atomic writes, archive zip-bomb limits, streaming `CSVDistributionProfiler`, `GitSubprocessRevisionProbe`, and contract adapters (`Frictionless`, `ODCS`, `OpenAPI`).
- `test_crypto_and_snapshot_store.py`: Ed25519 DSSE signing/verification, authority inversion, `ProviderRegistry` `entry_points` isolation, PEM key loaders, `StrEnum` YAML serialization, and file-lock snapshot anti-rollback.
- `test_schemas_and_docs_parity.py`: `_schemas/` byte parity against `usecases/odkn/schema/`, `locatorRef` SSRF grammar, `GLOSSARY.md` `12`-`StrEnum` parity, `METHODOLOGY.md` frontmatter validity, `API_REFERENCE.md` `--check` parity, `pyproject.toml == ODKN_VERSION`, and `agent_worktree.py` confinement/lifecycle safety.

## Invariants

- Strictly offline (network sockets blocked via `conftest.py`).

## Verification

- Run: `PYTHONPATH=src pytest tests/integration -v`
