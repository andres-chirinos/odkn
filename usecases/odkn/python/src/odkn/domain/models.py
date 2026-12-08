"""ODKN canonical domain models, diagnostics, and Ubiquitous Language StrEnums."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, BinaryIO, Literal

ODKN_VERSION = "0.5.0"
SCHEMA_VERSION = "0.3"
CATALOG_FORMAT_VERSION = "1.0.0"
DESCRIPTION_MAX_CHARS = 160


class MinTrustProfile(StrEnum):
    DISCOVERY = "discovery"
    PRODUCTION = "production"
    REGULATED = "regulated"


class SignerRole(StrEnum):
    CONCEPT_SIGNER = "concept_signer"
    BUNDLE_MAINTAINER = "bundle_maintainer"
    OPS_SIGNER = "ops_signer"
    GOVERNANCE_SIGNER = "governance_signer"
    CLI_EXECUTOR_SIGNER = "cli_executor_signer"


class AttestationRole(StrEnum):
    CUSTODIAN = "custodian"
    CURATOR = "curator"
    OBSERVER = "observer"


class EntityType(StrEnum):
    INDIVIDUAL = "individual"
    INSTITUTION = "institution"
    AUTOMATION = "automation"


class CryptoTier(StrEnum):
    UNSIGNED = "unsigned"
    AUTOMATION_SIGNED = "automation-signed"
    HUMAN_SIGNED = "human-signed"
    INSTITUTION_SIGNED = "institution-signed"


class TrustTier(StrEnum):
    UNVERIFIED = "unverified"
    MACHINE_CONFIRMED = "machine-confirmed"
    HUMAN_REVIEWED = "human-reviewed"


class WrapperProvenance(StrEnum):
    OFFICIAL_CUSTODIAN = "official-custodian"
    THIRD_PARTY_ADAPTER = "third-party-adapter"


class AccessTierHint(StrEnum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class AccessKind(StrEnum):
    TABULAR_DESCRIPTOR = "tabular-descriptor"
    SERVER_SQL = "server-sql"
    API_STREAM = "api-stream"
    CLI_SANDBOX = "cli-sandbox"
    DATA_SERVICE = "data-service"


class DriftStatus(StrEnum):
    UNKNOWN = "unknown"
    OK = "ok"
    DRIFTED = "drifted"
    NETWORK_ERROR = "network_error"
    SKIPPED_DEPRECATED = "skipped_deprecated"


class TLPLevel(StrEnum):
    CLEAR = "TLP:CLEAR"
    GREEN = "TLP:GREEN"
    AMBER = "TLP:AMBER"
    AMBER_STRICT = "TLP:AMBER+STRICT"
    RED = "TLP:RED"


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


SEVERITY_ERROR = Severity.ERROR
SEVERITY_WARNING = Severity.WARNING
SEVERITY_INFO = Severity.INFO

ROLE_CONCEPT_SIGNER = SignerRole.CONCEPT_SIGNER
ROLE_BUNDLE_MAINTAINER = SignerRole.BUNDLE_MAINTAINER
ROLE_OPS_SIGNER = SignerRole.OPS_SIGNER
ROLE_GOVERNANCE_SIGNER = SignerRole.GOVERNANCE_SIGNER
ROLE_CLI_EXECUTOR_SIGNER = SignerRole.CLI_EXECUTOR_SIGNER

ATTESTATION_ROLE_CUSTODIAN = AttestationRole.CUSTODIAN
ATTESTATION_ROLE_CURATOR = AttestationRole.CURATOR
ATTESTATION_ROLE_OBSERVER = AttestationRole.OBSERVER

WRAPPER_PROVENANCE_OFFICIAL = WrapperProvenance.OFFICIAL_CUSTODIAN
WRAPPER_PROVENANCE_THIRD_PARTY = WrapperProvenance.THIRD_PARTY_ADAPTER


class BundleSizeLimitError(ValueError):
    """Raised when a bundle file or stream exceeds its configured max_bytes ceiling."""


class ContractParseError(ValueError):
    """Raised when a data or service contract exceeds safety bounds or fails strict parsing."""


class CatalogExportError(ValueError):
    """Raised when `odkn catalog export` aborts fail-closed due to bundle integrity or policy violations."""

    def __init__(self, message: str, findings: tuple[Finding, ...] = ()) -> None:
        super().__init__(message)
        self.findings: tuple[Finding, ...] = tuple(findings)


@dataclass
class CatalogExportOptions:
    """Pure options controlling offline static catalog compilation."""

    min_trust: str = "discovery"
    max_tlp: str = "TLP:CLEAR"
    acknowledge_static_exposure: bool = False
    max_preview_rows: int = 50
    emit_csv: bool = False
    allow_empty: bool = False
    bundle_slugs: tuple[str, ...] = ()
    now: datetime | None = None


@dataclass(frozen=True, slots=True)
class CatalogExportReport:
    """Out-of-tree operator report emitted by `odkn catalog export` (never written inside `-o`)."""

    catalog_format_version: str
    generated_at: str
    output_dir: str
    manifest_sha256: str
    bundles_processed: int
    exported_concepts: int
    omitted_tlp: int
    omitted_min_trust: int
    metadata_only_restricted_tier_concepts: int
    previews_omitted_personal_data: int
    pii_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog_format_version": self.catalog_format_version,
            "generated_at": self.generated_at,
            "output_dir": self.output_dir,
            "manifest_sha256": self.manifest_sha256,
            "bundles_processed": self.bundles_processed,
            "exported_concepts": self.exported_concepts,
            "omitted_tlp": self.omitted_tlp,
            "omitted_min_trust": self.omitted_min_trust,
            "metadata_only_restricted_tier_concepts": self.metadata_only_restricted_tier_concepts,
            "previews_omitted_personal_data": self.previews_omitted_personal_data,
            "pii_warnings": list(self.pii_warnings),
        }


@dataclass(frozen=True, slots=True)
class BoundedStream:
    """Context-managed bounded binary stream carrying full file size, truncation flag, and optional full SHA-256."""

    stream: BinaryIO
    total_size: int
    truncated: bool
    full_sha256: str | None = None

    def __enter__(self) -> BoundedStream:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stream.close()


@dataclass
class OKFDocument:
    frontmatter: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    ambiguous_yaml11_keys: list[str] = field(default_factory=list)


@dataclass
class ConceptEntry:
    concept_id: str
    rel_path: str
    raw: bytes
    doc: OKFDocument


@dataclass(frozen=True)
class ContractField:
    contract_path: str
    resource: str
    field: str
    raw_type: str
    required: bool
    description: str = ""
    field_format: str = ""

    def __post_init__(self) -> None:
        if len(self.description) > DESCRIPTION_MAX_CHARS:
            object.__setattr__(self, "description", self.description[:DESCRIPTION_MAX_CHARS])


@dataclass(frozen=True)
class VariableBinding:
    rel_path: str
    relations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileResult:
    observed_profile: dict[str, Any]
    target_sha256: str | None


@dataclass(frozen=True)
class ProviderEvidence:
    """Raw cryptographic evidence returned by a provider without node-authority claims."""

    statement: dict[str, Any] | None
    subject_id: str | None
    raw_status: Literal["valid", "invalid", "expired", "revoked", "error"]
    valid_until: datetime | None = None
    error_subcode: str | None = None
    error_message: str | None = None


@dataclass
class ValidationOptions:
    schema_path: str = ""
    access_schema_path: str = ""
    policy_schema_path: str = ""
    manifest_schema_path: str = ""
    min_trust: str = "discovery"
    check_crosswalk: bool = False


@dataclass
class Finding:
    """Deterministic validation or verification diagnostic."""

    code: str
    severity: str
    message: str
    subcode: str = ""
    concept_id: str = ""
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": str(self.severity),
            "message": self.message,
        }
        if self.subcode:
            out["subcode"] = self.subcode
        if self.concept_id:
            out["concept_id"] = self.concept_id
        if self.path:
            out["path"] = self.path
        return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort diagnostics deterministically by (path, code, subcode, severity, message)."""
    findings.sort(key=lambda f: (f.path, f.code, f.subcode, str(f.severity), f.message))
    return findings


@dataclass
class AttributionResult:
    provider_id: str
    subject_id: str
    entity_type: str
    status: str
    trusted_by_node: bool
    roles: list[str] = field(default_factory=list)
    valid_until: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "provider_id": self.provider_id,
            "subject_id": self.subject_id,
            "entity_type": str(self.entity_type),
            "status": self.status,
            "trusted_by_node": self.trusted_by_node,
        }
        if self.roles:
            out["roles"] = [str(r) for r in self.roles]
        if self.valid_until is not None:
            out["valid_until"] = self.valid_until
        return out


@dataclass
class VerificationReport:
    concept_id: str
    trust_tier: str = "unverified"
    is_stale: bool = False
    crypto_tier: str = "unsigned"
    crypto_verified: bool = False
    origin_verified: bool = False
    observed_attestation: dict[str, Any] | None = None
    drift_status: str = "unknown"
    trust_snapshot_synced_at: str | None = None
    verified_attributions: list[AttributionResult] = field(default_factory=list)
    diagnostics: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "concept_id": self.concept_id,
            "trust_tier": str(self.trust_tier),
            "is_stale": self.is_stale,
            "crypto_tier": str(self.crypto_tier),
            "crypto_verified": self.crypto_verified,
            "origin_verified": self.origin_verified,
            "observed_attestation": self.observed_attestation,
            "drift_status": str(self.drift_status),
            "trust_snapshot_synced_at": self.trust_snapshot_synced_at,
            "verified_attributions": [a.to_dict() for a in self.verified_attributions],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


@dataclass
class VerifyConceptResult:
    """Verified Execution Plan emitted by `odkn verify --json` and the native Python SDK."""

    concept_id: str
    ok: bool
    bundle_tlp_ceiling: str = ""
    effective_tlp: str = ""
    restricted: bool = False
    allow_external_llm_context: bool = True
    verified_hashes: dict[str, str] = field(default_factory=dict)
    resolved_local_paths: dict[str, str] = field(default_factory=dict)
    concept_report: VerificationReport | None = None
    access_report: VerificationReport | None = None
    policy_report: VerificationReport | None = None
    access_descriptor: dict[str, Any] | None = None
    governance_hint: dict[str, Any] | None = None
    degraded_layers: dict[str, str] = field(default_factory=dict)
    bundle_findings: list[Finding] = field(default_factory=list)
    snapshot_valid_end: str | None = None
    error: str = ""
    schema_version: str = SCHEMA_VERSION
    odkn_version: str = ODKN_VERSION

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "odkn_version": self.odkn_version,
            "ok": self.ok,
            "concept_id": self.concept_id,
            "bundle_tlp_ceiling": self.bundle_tlp_ceiling,
            "effective_tlp": self.effective_tlp,
            "restricted": self.restricted,
            "allow_external_llm_context": self.allow_external_llm_context,
            "verified_hashes": dict(self.verified_hashes),
            "resolved_local_paths": dict(self.resolved_local_paths),
            "concept_report": self.concept_report.to_dict() if self.concept_report else None,
            "access_report": self.access_report.to_dict() if self.access_report else None,
            "policy_report": self.policy_report.to_dict() if self.policy_report else None,
            "access_descriptor": self.access_descriptor,
            "governance_hint": self.governance_hint,
            "degraded_layers": dict(self.degraded_layers),
            "bundle_findings": [f.to_dict() for f in self.bundle_findings],
        }
        if self.snapshot_valid_end is not None:
            out["snapshot_valid_end"] = self.snapshot_valid_end
        if self.error:
            out["error"] = self.error
        return out


@dataclass
class VerifiedConceptView:
    """Public verified concept cache projection returned by BundleVerifier."""

    entry: ConceptEntry
    report: VerificationReport
    access_report: VerificationReport | None = None
    policy_report: VerificationReport | None = None
    access_descriptor: dict[str, Any] | None = None
    governance_hint: dict[str, Any] | None = None
    degraded_layers: dict[str, str] = field(default_factory=dict)
    policy_corrupted: bool = False
    effective_tlp: str = ""
    restricted: bool = False
    allow_external_llm_context: bool = True
    verified_hashes: dict[str, str] = field(default_factory=dict)
    resolved_local_paths: dict[str, str] = field(default_factory=dict)
    primary_signer_role: str | None = None
    primary_signer_subject: str | None = None

    @property
    def allow_external_llm(self) -> bool:
        return self.allow_external_llm_context


@dataclass
class BundleVerifyResult:
    reports: dict[str, VerificationReport] = field(default_factory=dict)
    access_reports: dict[str, VerificationReport] = field(default_factory=dict)
    policy_reports: dict[str, VerificationReport] = field(default_factory=dict)
    degraded_layers: dict[str, dict[str, str]] = field(default_factory=dict)
    bundle_findings: list[Finding] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    concepts: dict[str, ConceptEntry] = field(default_factory=dict)
    file_bytes: dict[str, bytes] = field(default_factory=dict)
    snapshot_valid_end: datetime | None = None
    snapshot_invalid: bool = False
    has_unreadable_concepts: bool = False
    oversize_paths: set[str] = field(default_factory=set)
    concept_attestation_roles: dict[str, dict[tuple[str, str], str]] = field(default_factory=dict)


@dataclass
class NodeProviderOverride:
    enabled: bool = False
    entity_type: str = "individual"
    roles: list[str] = field(default_factory=list)
    public_keys: list[str] = field(default_factory=list)
    revoked: list[str] = field(default_factory=list)
    allowed_subjects: list[str] = field(default_factory=list)
    trust_provider_verified: bool = False
    config: dict[str, Any] = field(default_factory=dict)
    root_sha256: str = ""


@dataclass
class NodeTrustConfig:
    registry_url: str = ""
    root_sha256: str = ""
    providers: dict[str, NodeProviderOverride] = field(default_factory=dict)
    custodians: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> NodeTrustConfig:
        if not raw:
            return cls()
        provs: dict[str, NodeProviderOverride] = {}
        for pid, pdata in (raw.get("providers") or {}).items():
            if isinstance(pdata, dict):
                provs[pid] = NodeProviderOverride(
                    enabled=bool(pdata.get("enabled", False)),
                    entity_type=str(pdata.get("entity_type") or "individual"),
                    roles=[str(r) for r in (pdata.get("roles") or [])],
                    public_keys=list(pdata.get("public_keys") or []),
                    revoked=list(pdata.get("revoked") or []),
                    allowed_subjects=list(pdata.get("allowed_subjects") or []),
                    trust_provider_verified=bool(pdata.get("trust_provider_verified", False)),
                    config=dict(pdata.get("config") or {}),
                    root_sha256=str(pdata.get("root_sha256") or ""),
                )
        return cls(
            registry_url=str(raw.get("registry_url") or ""),
            root_sha256=str(raw.get("root_sha256") or ""),
            providers=provs,
            custodians=dict(raw.get("custodians") or {}),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
