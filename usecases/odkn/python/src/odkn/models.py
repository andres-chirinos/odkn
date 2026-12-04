"""ODKN v0.3 core data models and deterministic diagnostics."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ODKN_VERSION = "0.3.0"
SCHEMA_VERSION = "0.3"

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"

ROLE_CONCEPT_SIGNER = "concept_signer"
ROLE_BUNDLE_MAINTAINER = "bundle_maintainer"
ROLE_OPS_SIGNER = "ops_signer"
ROLE_GOVERNANCE_SIGNER = "governance_signer"
ROLE_CLI_EXECUTOR_SIGNER = "cli_executor_signer"

ATTESTATION_ROLE_CUSTODIAN = "custodian"
ATTESTATION_ROLE_CURATOR = "curator"
ATTESTATION_ROLE_OBSERVER = "observer"

WRAPPER_PROVENANCE_OFFICIAL = "official-custodian"
WRAPPER_PROVENANCE_THIRD_PARTY = "third-party-adapter"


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
            "severity": self.severity,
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
    findings.sort(key=lambda f: (f.path, f.code, f.subcode, f.severity, f.message))
    return findings


@dataclass
class AttributionResult:
    provider_id: str
    subject_id: str
    entity_type: str  # individual | institution | automation
    status: str  # valid | expired | revoked | suspended | unknown_stale
    trusted_by_node: bool
    roles: list[str] = field(default_factory=list)
    valid_until: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "provider_id": self.provider_id,
            "subject_id": self.subject_id,
            "entity_type": self.entity_type,
            "status": self.status,
            "trusted_by_node": self.trusted_by_node,
        }
        if self.roles:
            out["roles"] = list(self.roles)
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
            "trust_tier": self.trust_tier,
            "is_stale": self.is_stale,
            "crypto_tier": self.crypto_tier,
            "crypto_verified": self.crypto_verified,
            "origin_verified": self.origin_verified,
            "observed_attestation": self.observed_attestation,
            "drift_status": self.drift_status,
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
                    roles=list(pdata.get("roles") or []),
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
