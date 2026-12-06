# In-Memory Port Fakes (`tests/fakes/`)

## Overview

Pure in-memory implementations of Driven Port `Protocol`s (`domain/ports.py`) used by `tests/unit/` and `tests/property/` to exercise `application/` workflows and anti-rollback state machines with zero disk, subprocess, or cryptographic library I/O.

## Modules

- **in_memory_ports.py:** Provides `InMemoryBundleWriter`, `InMemorySnapshotStateStore`, `StaticRevisionProbe`, `StubVerificationProvider` (deterministic HMAC-SHA256 DSSE signer/verifier), and `InMemoryProviderLookup`.

> [!NOTE]
> AST boundary tests in `tests/unit/test_architecture.py` verify that `tests/fakes/` never imports `odkn.adapters` or `odkn.entrypoints`, and contract tests in `tests/integration/test_port_contracts.py` verify behavioral parity against real filesystem adapters.
