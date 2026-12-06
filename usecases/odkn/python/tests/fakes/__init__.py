"""In-memory test doubles implementing odkn.domain.ports Protocols for fast unit and property tests."""

from __future__ import annotations

from .in_memory_ports import (
    InMemoryBundleWriter,
    InMemoryProviderLookup,
    InMemorySnapshotStateStore,
    StaticRevisionProbe,
    StubVerificationProvider,
)

__all__ = [
    "InMemoryBundleWriter",
    "InMemoryProviderLookup",
    "InMemorySnapshotStateStore",
    "StaticRevisionProbe",
    "StubVerificationProvider",
]
