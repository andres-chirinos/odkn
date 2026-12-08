# `odkn` — Open Data Knowledge Network Python SDK, CLI & Offline MCP Server

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

Reference Python SDK, structural validator, offline Ed25519 DSSE v1.0 cryptographic verifier, deterministic distribution profiler, and Model Context Protocol (MCP) stdio server for the **Open Data Knowledge Network (ODKN)** layered over **Open Knowledge Format (OKF v0.3)**.

## Installation

```bash
pip install odkn
```

Runtime dependencies are minimal and strictly offline (`pyyaml`, `jsonschema`, `cryptography`, `click`).

## Quickstart

### 1. Python SDK (`ODKNClient` & `BundleVerifier`)

```python
from odkn import MinTrustProfile, ODKNClient

client = ODKNClient(min_trust=MinTrustProfile.PRODUCTION, allow_default_paths=False)

# Single-pass structural + cryptographic validation
findings = client.validate("./my-bundle", verify=True, check_crosswalk=True)

# Fail-closed Verified Execution Plan & anti-TOCTOU asset reads
verifier = client.open("./my-bundle")
plan = verifier.verify_concept("datasets/mobility")
if plan.ok:
    raw_contract = verifier.read_verified_asset("datasets/mobility", "datasets/contract.json")

# Compile 1..N bundles into a versioned static catalog export (catalog_format_version: 1.0.0)
report = client.export_catalog(["./bundle-a", "./bundle-b"], "./catalog-out")
```

### 2. Command-Line Interface (`odkn` / `python -m odkn`)

```bash
# Validate Layer 1/2/3 structure, TLP visibility lattice, and crosswalks
odkn validate ./my-bundle --verify --min-trust production --check-crosswalk --json

# Sign concepts, access/policy layers, index.md, and monotonic snapshot.sig.json
odkn sign ./my-bundle --key ./ed25519-priv.pem --all --generation 1

# Profile local CSV distributions offline into .odkn/drift/
odkn profile ./my-bundle --json

# Compile a deterministic offline static catalog export (v1.0.0 wire contract)
odkn catalog export ./my-bundle --no-default-trust-config -o ./catalog-out --json

# Serve verified bundle concepts over 100% offline JSON-RPC 2.0 MCP stdio
odkn mcp serve --bundle ./my-bundle --min-trust production
```

## Architecture & Security Guarantees

- **Cosmic Python Hexagonal + Tactical DDD Layout:** Pure zero-I/O `odkn.domain` (6 immutable Value Objects, 12 `StrEnum`s, `@runtime_checkable` Driven Port `Protocol`s, `MemoryBundle`), port-injected `odkn.application` workflows, confined `odkn.adapters` (YAML 1.2 Core Schema, `O_NOFOLLOW` filesystem reads, zip-bomb-guarded archives, Ed25519 DSSE, locked anti-rollback snapshot store), and thin `odkn.entrypoints` (`CLI`, `ODKNClient`, `MCPServer`).
- **100% Offline & Fail-Closed:** Zero network sockets opened during validation, signing, profiling, or MCP serving; session-wide uniform anti-oracle error masking for restricted (`TLP:AMBER` / `TLP:AMBER+STRICT` / `L2` / `L3`) bundles.
- **PEP 561 Typed (`py.typed`):** Full static type annotations across all `93` root exports and `15` legacy compatibility shims.

## Documentation & Source Links

- **Complete API, CLI, MCP & Port Reference:** [`API_REFERENCE.md`](https://github.com/andres-chirinos/odkn/blob/main/usecases/odkn/python/API_REFERENCE.md)
- **Normative ODKN Profile Specification:** [`usecases/odkn/README.md`](https://github.com/andres-chirinos/odkn/blob/main/usecases/odkn/README.md)
- **Package Internals & Test Suite (`unit`, `property`, `integration`, `blackbox`, `conformance`):** [`src/odkn/README.md`](https://github.com/andres-chirinos/odkn/blob/main/usecases/odkn/python/src/odkn/README.md) · [`tests/README.md`](https://github.com/andres-chirinos/odkn/blob/main/usecases/odkn/python/tests/README.md) · [`scripts/README.md`](https://github.com/andres-chirinos/odkn/blob/main/usecases/odkn/python/scripts/README.md)
