"""Pure orthogonal trust, authority inversion, current-verification, and freshness policies."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from .models import (
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_CUSTODIAN,
    ATTESTATION_ROLE_OBSERVER,
    ROLE_CLI_EXECUTOR_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    SEVERITY_ERROR,
    AccessKind,
    AttributionResult,
    CryptoTier,
    EntityType,
    MinTrustProfile,
    TrustTier,
    VerificationReport,
)
from .value_objects import Timestamp

VALID_ATTESTATION_ROLES: frozenset[str] = frozenset(
    {
        str(ATTESTATION_ROLE_CUSTODIAN),
        str(ATTESTATION_ROLE_CURATOR),
        str(ATTESTATION_ROLE_OBSERVER),
    }
)

POISON_SUBCODES: frozenset[str] = frozenset(
    {
        "SIG_MD_MISMATCH",
        "SIG_ASSET_MISMATCH",
        "SIG_ASSET_OMITTED",
        "SIG_DUPLICATE_ENVELOPE",
    }
)


def passes_min_trust(rep: VerificationReport | None, min_trust: str) -> bool:
    """Evaluate Layer 1 concept admission under discovery, production, or regulated profiles."""
    if rep is None:
        return False
    for d in rep.diagnostics:
        if d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR:
            return False
    if min_trust in ("", MinTrustProfile.DISCOVERY):
        return True
    if min_trust == MinTrustProfile.PRODUCTION:
        return rep.crypto_verified and rep.crypto_tier in (CryptoTier.HUMAN_SIGNED, CryptoTier.INSTITUTION_SIGNED)
    if min_trust == MinTrustProfile.REGULATED:
        return (
            rep.trust_tier == TrustTier.HUMAN_REVIEWED
            and not rep.is_stale
            and rep.crypto_verified
            and rep.crypto_tier == CryptoTier.INSTITUTION_SIGNED
        )
    return False


def passes_descriptor_min_trust(
    rep: VerificationReport | None,
    min_trust: str,
    require_human_or_inst: bool = False,
) -> bool:
    """Evaluate Layer 2/3 descriptor admission under discovery, production, or regulated profiles."""
    if rep is not None:
        for d in rep.diagnostics:
            if d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR:
                return False
    if min_trust in ("", MinTrustProfile.DISCOVERY):
        return True
    if rep is None or not rep.crypto_verified:
        return False
    if min_trust == MinTrustProfile.PRODUCTION:
        if require_human_or_inst:
            return rep.crypto_tier in (CryptoTier.HUMAN_SIGNED, CryptoTier.INSTITUTION_SIGNED)
        return rep.crypto_tier in (
            CryptoTier.AUTOMATION_SIGNED,
            CryptoTier.HUMAN_SIGNED,
            CryptoTier.INSTITUTION_SIGNED,
        )
    if min_trust == MinTrustProfile.REGULATED:
        return rep.crypto_tier in (CryptoTier.HUMAN_SIGNED, CryptoTier.INSTITUTION_SIGNED)
    return False


def _compute_is_stale(raw_stale_after: Any, now_ts: Timestamp) -> bool:
    if raw_stale_after is None or raw_stale_after == "":
        return False
    if isinstance(raw_stale_after, bool):
        return True
    try:
        stale_ts = Timestamp.parse(raw_stale_after, allow_naive_utc=False)
    except ValueError:
        return True
    return now_ts >= stale_ts


def compute_trust_tier(fm: Mapping[str, Any], now: datetime) -> tuple[str, bool]:
    """Compute `(trust_tier, is_stale)` per OKF v0.3 SPEC.md §5.2, §5.3, and §5.5."""
    now_ts = Timestamp.parse(now, allow_naive_utc=True)
    is_stale = _compute_is_stale(fm.get("stale_after"), now_ts)

    raw_gen = fm.get("generated")
    gen_ts: Timestamp | None = None
    if raw_gen is not None and raw_gen != "" and raw_gen != []:
        if not isinstance(raw_gen, Mapping):
            return str(TrustTier.UNVERIFIED), is_stale
        raw_gen_at = raw_gen.get("at")
        if raw_gen_at is not None and raw_gen_at != "":
            if isinstance(raw_gen_at, bool):
                return str(TrustTier.UNVERIFIED), is_stale
            try:
                gen_ts = Timestamp.parse(raw_gen_at, allow_naive_utc=False)
            except ValueError:
                return str(TrustTier.UNVERIFIED), is_stale

    raw_verified = fm.get("verified")
    if isinstance(raw_verified, Mapping):
        events: list[Any] = [raw_verified]
    elif isinstance(raw_verified, list):
        events = raw_verified
    else:
        return str(TrustTier.UNVERIFIED), is_stale

    current_actors: list[str] = []
    for item in events:
        if not isinstance(item, Mapping):
            continue
        by_val = item.get("by")
        at_val = item.get("at")
        if not isinstance(by_val, str) or not by_val.strip():
            continue
        if at_val is None or at_val == "" or isinstance(at_val, bool):
            continue
        try:
            ver_ts = Timestamp.parse(at_val, allow_naive_utc=False)
        except ValueError:
            continue
        if gen_ts is not None and ver_ts < gen_ts:
            continue
        current_actors.append(by_val.strip())

    if not current_actors:
        return str(TrustTier.UNVERIFIED), is_stale
    if any(actor.startswith("human:") and len(actor) > len("human:") for actor in current_actors):
        return str(TrustTier.HUMAN_REVIEWED), is_stale
    return str(TrustTier.MACHINE_CONFIRMED), is_stale


def crypto_tier_from_attrs(attrs: Sequence[AttributionResult]) -> str:
    """Derive highest trusted cryptographic entity tier from verified attributions."""
    trusted = [a for a in attrs if a.trusted_by_node and a.status == "valid"]
    if any(a.entity_type == EntityType.INSTITUTION for a in trusted):
        return str(CryptoTier.INSTITUTION_SIGNED)
    if any(a.entity_type == EntityType.INDIVIDUAL for a in trusted):
        return str(CryptoTier.HUMAN_SIGNED)
    if any(a.entity_type == EntityType.AUTOMATION for a in trusted):
        return str(CryptoTier.AUTOMATION_SIGNED)
    return str(CryptoTier.UNSIGNED)


def match_custodian_subject(custodians: Mapping[str, str], concept_id: str) -> str | None:
    """Return exact or longest-prefix custodian subject authorized for concept_id."""
    if not custodians or not concept_id:
        return None
    if concept_id in custodians:
        return custodians[concept_id]
    best_prefix = ""
    best_subject: str | None = None
    for pattern, subj in custodians.items():
        if pattern.endswith("/") and concept_id.startswith(pattern) and len(pattern) > len(best_prefix):
            best_prefix = pattern
            best_subject = subj
    return best_subject


def resolve_required_artifact_role(layer: str, parsed_descriptor: Mapping[str, Any] | None) -> str:
    """Return required SignerRole for Layer 2 (`access`) or Layer 3 (`policy`) artifacts."""
    if layer == "policy":
        return str(ROLE_GOVERNANCE_SIGNER)
    if layer != "access":
        raise ValueError(f"unsupported artifact layer {layer!r}")
    if not isinstance(parsed_descriptor, Mapping):
        raise ValueError("access descriptor must be a JSON object")
    resources = parsed_descriptor.get("resources")
    if isinstance(resources, list) and any(
        isinstance(r, Mapping) and r.get("access_kind") == AccessKind.CLI_SANDBOX for r in resources
    ):
        return str(ROLE_CLI_EXECUTOR_SIGNER)
    return str(ROLE_OPS_SIGNER)
