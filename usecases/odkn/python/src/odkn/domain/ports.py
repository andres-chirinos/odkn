"""Hexagonal Driven Port Protocols, pure plugin registries, VerificationContext, and VerifyOptions."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from .models import (
    BoundedStream,
    ContractField,
    Finding,
    NodeProviderOverride,
    NodeTrustConfig,
    OKFDocument,
    ProfileResult,
    ProviderEvidence,
)

if TYPE_CHECKING:
    from pathlib import Path

FrontmatterParserFn = Callable[[bytes], OKFDocument]
ContractParserFn = Callable[[bytes, str], Any]
SchemaValidatorFn = Callable[[Any], str | None]
Ed25519SignFn = Callable[[bytes], tuple[str, str]]


@dataclass(frozen=True, slots=True)
class SnapshotCheckResult:
    """Result of an atomic anti-rollback snapshot generation check-and-record transaction."""

    ok: bool
    subcode: str = ""
    message: str = ""
    prior_exists: bool = False


@runtime_checkable
class ReadableBundlePort(Protocol):
    """Read-only, root-confined bundle port supporting single-descriptor verified reads and streaming."""

    is_immutable: bool

    def exists(self, rel_path: str) -> bool: ...

    def list_files(self, prefix: str = "") -> list[str]: ...

    def sha256_file(self, rel_path: str, chunk_size: int = 65536) -> str: ...

    def read_bytes(self, rel_path: str, *, max_bytes: int | None = None) -> bytes: ...

    def read_verified_blob(self, rel_path: str, *, max_bytes: int = 4 << 20) -> tuple[bytes, str]: ...

    def open_bounded_stream(
        self,
        rel_path: str,
        *,
        max_bytes: int,
        compute_full_sha256: bool = False,
    ) -> BoundedStream: ...


@runtime_checkable
class AtomicBundleWriterPort(Protocol):
    """Confined atomic file writer port preventing symlink escape and torn writes."""

    def write_text_atomic(self, rel_path: str, content: str, *, mode: int = 0o644) -> None: ...

    def write_bytes_atomic(self, rel_path: str, data: bytes, *, mode: int = 0o644) -> None: ...


@runtime_checkable
class SnapshotStateStorePort(Protocol):
    """Cross-platform locked anti-rollback snapshot state store port."""

    def verify_and_record(
        self,
        signer_subject_id: str,
        bundle_id: str,
        snapshot: tuple[int, str, datetime] | None,
    ) -> SnapshotCheckResult: ...


@runtime_checkable
class GitRevisionProbePort(Protocol):
    """Offline revision/tree-hash probe port."""

    def probe_main_sha(self) -> str: ...


@dataclass(frozen=True)
class VerificationContext:
    """Read-only context passed to VerificationProvider.verify()."""

    node_config: NodeTrustConfig
    provider_config: NodeProviderOverride
    config: MappingProxyType[str, Any]
    now: datetime
    bundle: ReadableBundlePort


@runtime_checkable
class VerificationProvider(Protocol):
    """Protocol implemented by built-in and entry_point cryptographic providers."""

    provider_id: str

    def can_verify(self, entry: dict[str, Any]) -> bool: ...

    def verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]: ...


@runtime_checkable
class ProviderLookupPort(Protocol):
    """Lazy provider lookup port decoupling domain/application from importlib.metadata."""

    def resolve(self, provider_id: str, node_config: NodeTrustConfig) -> VerificationProvider | None: ...


@dataclass
class VerifyOptions:
    node_config: NodeTrustConfig = field(default_factory=NodeTrustConfig)
    require_signed: bool = False
    min_trust: str = "discovery"
    now: datetime | None = None
    providers: ProviderLookupPort | Mapping[str, VerificationProvider] | None = None
    state_dir: str | Path | None = None


@runtime_checkable
class ContractSchemaAdapter(Protocol):
    """Pluggable data/service contract schema extraction adapter."""

    name: str

    def supports(self, standard: str, path: str, parsed: Any) -> bool: ...

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: ReadableBundlePort,
        *,
        asset_reader: Callable[[str], bytes] | None = None,
        diagnostics: list[Finding] | None = None,
    ) -> list[ContractField]: ...

    def resolve_fragment(self, fragment: str, fields: Sequence[ContractField]) -> ContractField | None: ...


class ContractAdapterRegistry:
    """Pure in-memory registry of pluggable ContractSchemaAdapter instances."""

    def __init__(self) -> None:
        self._adapters: dict[str, ContractSchemaAdapter] = {}
        self._order: list[str] = []

    def register(self, adapter: ContractSchemaAdapter) -> None:
        if not isinstance(adapter, ContractSchemaAdapter):
            raise TypeError("adapter must implement ContractSchemaAdapter protocol")
        name = getattr(adapter, "name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("adapter.name must be a non-empty string")
        if name in self._adapters:
            raise ValueError(f"contract adapter {name!r} is already registered")
        self._adapters[name] = adapter
        self._order.append(name)

    def get(self, name: str) -> ContractSchemaAdapter | None:
        return self._adapters.get(name)

    def resolve(self, standard: str, path: str, parsed: Any) -> ContractSchemaAdapter | None:
        for name in self._order:
            adapter = self._adapters[name]
            if adapter.supports(standard, path, parsed):
                return adapter
        return None


@runtime_checkable
class DistributionProfiler(Protocol):
    """Pluggable local distribution profiler protocol."""

    name: str

    def supports(self, media_type: str, path: str) -> bool: ...

    def profile(
        self,
        bundle: ReadableBundlePort,
        rel_path: str,
        *,
        fields: Sequence[ContractField],
        max_rows: int,
        max_bytes: int,
        now: datetime,
    ) -> ProfileResult: ...


class ProfilerRegistry:
    """Pure in-memory registry of pluggable DistributionProfiler instances."""

    def __init__(self) -> None:
        self._profilers: dict[str, DistributionProfiler] = {}
        self._order: list[str] = []

    def register(self, profiler: DistributionProfiler) -> None:
        if not isinstance(profiler, DistributionProfiler):
            raise TypeError("profiler must implement DistributionProfiler protocol")
        name = getattr(profiler, "name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("profiler.name must be a non-empty string")
        if name in self._profilers:
            raise ValueError(f"profiler {name!r} is already registered")
        self._profilers[name] = profiler
        self._order.append(name)

    def get(self, name: str) -> DistributionProfiler | None:
        return self._profilers.get(name)

    def resolve(self, media_type: str, path: str) -> DistributionProfiler | None:
        for name in self._order:
            profiler = self._profilers[name]
            if profiler.supports(media_type, path):
                return profiler
        return None


__all__ = [
    "AtomicBundleWriterPort",
    "BoundedStream",
    "ContractAdapterRegistry",
    "ContractParserFn",
    "ContractSchemaAdapter",
    "DistributionProfiler",
    "Ed25519SignFn",
    "FrontmatterParserFn",
    "GitRevisionProbePort",
    "ProfilerRegistry",
    "ProviderLookupPort",
    "ReadableBundlePort",
    "SchemaValidatorFn",
    "SnapshotCheckResult",
    "SnapshotStateStorePort",
    "VerificationContext",
    "VerificationProvider",
    "VerifyOptions",
]
