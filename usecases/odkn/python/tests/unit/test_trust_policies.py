"""Exhaustive white-box unit tests for ODKN orthogonal trust, authority, and freshness policies."""

from __future__ import annotations

import itertools
from datetime import UTC, datetime
from typing import Any

import pytest

from odkn.domain.models import (
    ROLE_CLI_EXECUTOR_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    AttributionResult,
    CryptoTier,
    EntityType,
    Finding,
    MinTrustProfile,
    TrustTier,
    VerificationReport,
)
from odkn.domain.trust_policy import (
    compute_trust_tier,
    crypto_tier_from_attrs,
    match_custodian_subject,
    passes_descriptor_min_trust,
    passes_min_trust,
    resolve_required_artifact_role,
)

_PROFILES = ("", "discovery", "production", "regulated", "unknown-profile")
_TRUST_TIERS = ("unverified", "machine-confirmed", "human-reviewed")
_IS_STALE = (False, True)
_CRYPTO_VERIFIED = (False, True)
_CRYPTO_TIERS = ("unsigned", "automation-signed", "human-signed", "institution-signed")
_HAS_E007_ERROR = (False, True)


def _reference_passes_min_trust(
    profile: str,
    trust_tier: str,
    is_stale: bool,
    crypto_verified: bool,
    crypto_tier: str,
    has_e007: bool,
) -> bool:
    if has_e007:
        return False
    if profile in ("", "discovery"):
        return True
    if profile == "production":
        return crypto_verified and crypto_tier in ("human-signed", "institution-signed")
    if profile == "regulated":
        return (
            trust_tier == "human-reviewed"
            and not is_stale
            and crypto_verified
            and crypto_tier == "institution-signed"
        )
    return False


def test_passes_min_trust_exhaustive_480_state_truth_table() -> None:
    """Verify all 5 * 3 * 2 * 2 * 4 * 2 = 480 combinations (superset of 384-state matrix)."""
    assert passes_min_trust(None, "discovery") is False
    count = 0
    for profile, trust_tier, is_stale, crypto_verified, crypto_tier, has_e007 in itertools.product(
        _PROFILES, _TRUST_TIERS, _IS_STALE, _CRYPTO_VERIFIED, _CRYPTO_TIERS, _HAS_E007_ERROR
    ):
        count += 1
        diags = [Finding("ODKN-E007", SEVERITY_ERROR, "tampered")] if has_e007 else [
            Finding("ODKN-W008", SEVERITY_WARNING, "expired-warn")
        ]
        rep = VerificationReport(
            concept_id="datasets/item",
            trust_tier=trust_tier,
            is_stale=is_stale,
            crypto_tier=crypto_tier,
            crypto_verified=crypto_verified,
            diagnostics=diags,
        )
        expected = _reference_passes_min_trust(profile, trust_tier, is_stale, crypto_verified, crypto_tier, has_e007)
        assert passes_min_trust(rep, profile) is expected
    assert count == 480


def test_passes_descriptor_min_trust_truth_table() -> None:
    assert passes_descriptor_min_trust(None, "discovery") is True
    assert passes_descriptor_min_trust(None, "production") is False

    for profile, crypto_verified, crypto_tier, req_human_inst, has_e007 in itertools.product(
        _PROFILES, _CRYPTO_VERIFIED, _CRYPTO_TIERS, (False, True), _HAS_E007_ERROR
    ):
        diags = [Finding("ODKN-E007", SEVERITY_ERROR, "bad")] if has_e007 else []
        rep = VerificationReport(
            concept_id="datasets/item",
            crypto_tier=crypto_tier,
            crypto_verified=crypto_verified,
            diagnostics=diags,
        )
        if has_e007:
            expected = False
        elif profile in ("", "discovery"):
            expected = True
        elif not crypto_verified:
            expected = False
        elif profile == "production":
            expected = (
                crypto_tier in ("human-signed", "institution-signed")
                if req_human_inst
                else crypto_tier in ("automation-signed", "human-signed", "institution-signed")
            )
        elif profile == "regulated":
            expected = crypto_tier in ("human-signed", "institution-signed")
        else:
            expected = False
        assert passes_descriptor_min_trust(rep, profile, req_human_inst) is expected


@pytest.mark.parametrize(
    ("fm", "expected_tier", "expected_stale"),
    [
        # Absent generated & absent stale_after
        ({}, TrustTier.UNVERIFIED, False),
        ({"stale_after": ""}, TrustTier.UNVERIFIED, False),
        ({"stale_after": None}, TrustTier.UNVERIFIED, False),
        # SPEC §5.5 fail-closed stale_after on unparseable/boolean/expired values
        ({"stale_after": "not-a-timestamp"}, TrustTier.UNVERIFIED, True),
        ({"stale_after": True}, TrustTier.UNVERIFIED, True),
        ({"stale_after": "2026-12-03T12:00:00Z"}, TrustTier.UNVERIFIED, True),
        ({"stale_after": "2026-12-04T00:00:00Z"}, TrustTier.UNVERIFIED, False),
        # SPEC §5.2 bare {by, at} mapping normalization + absent/None generated
        ({"verified": {"by": "human:alice", "at": "2026-12-01T00:00:00Z"}}, TrustTier.HUMAN_REVIEWED, False),
        ({"generated": None, "verified": [{"by": "bot:ci", "at": "2026-12-01"}]}, TrustTier.MACHINE_CONFIRMED, False),
        # SPEC §5.3 current verification: verified.at >= generated.at
        (
            {
                "generated": {"by": "agent:x", "at": "2026-12-02T10:00:00Z"},
                "verified": [{"by": "human:alice", "at": "2026-12-02T09:59:59Z"}],
            },
            TrustTier.UNVERIFIED,
            False,
        ),
        (
            {
                "generated": {"by": "agent:x", "at": "2026-12-02T10:00:00Z"},
                "verified": [
                    {"by": "human:alice", "at": "2026-12-01T00:00:00Z"},
                    {"by": "process:nightly", "at": "2026-12-02T10:00:00Z"},
                ],
            },
            TrustTier.MACHINE_CONFIRMED,
            False,
        ),
        # Malformed non-mapping generated or unparseable generated.at fails closed to unverified
        (
            {
                "generated": "bad-scalar",
                "verified": [{"by": "human:alice", "at": "2026-12-03T00:00:00Z"}],
            },
            TrustTier.UNVERIFIED,
            False,
        ),
        (
            {
                "generated": {"by": "agent:x", "at": "naive-2026-12-01T10:00:00"},
                "verified": [{"by": "human:alice", "at": "2026-12-03T00:00:00Z"}],
            },
            TrustTier.UNVERIFIED,
            False,
        ),
        # Events missing 'by' or valid 'at' are ignored per SPEC §5.2
        (
            {
                "verified": [
                    {"by": "human:alice"},
                    {"by": "", "at": "2026-12-01T00:00:00Z"},
                    {"by": "human:", "at": "2026-12-01T00:00:00Z"},
                ]
            },
            TrustTier.MACHINE_CONFIRMED,
            False,
        ),
    ],
)
def test_compute_trust_tier_spec_52_53_55(
    fm: dict[str, Any], expected_tier: str, expected_stale: bool
) -> None:
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
    tier, is_stale = compute_trust_tier(fm, now)
    assert tier == expected_tier
    assert is_stale is expected_stale


def test_crypto_tier_custodian_matching_and_artifact_roles() -> None:
    assert crypto_tier_from_attrs([]) == CryptoTier.UNSIGNED
    a_untrusted = AttributionResult("localpubkey", "k1", EntityType.INSTITUTION, "valid", False)
    a_auto = AttributionResult("localpubkey", "k2", EntityType.AUTOMATION, "valid", True)
    a_ind = AttributionResult("localpubkey", "k3", EntityType.INDIVIDUAL, "valid", True)
    a_inst = AttributionResult("localpubkey", "k4", EntityType.INSTITUTION, "valid", True)
    assert crypto_tier_from_attrs([a_untrusted]) == CryptoTier.UNSIGNED
    assert crypto_tier_from_attrs([a_auto]) == CryptoTier.AUTOMATION_SIGNED
    assert crypto_tier_from_attrs([a_auto, a_ind]) == CryptoTier.HUMAN_SIGNED
    assert crypto_tier_from_attrs([a_ind, a_inst]) == CryptoTier.INSTITUTION_SIGNED

    custodians = {
        "datasets/": "ed25519:root",
        "datasets/finanzas/": "ed25519:fin",
        "datasets/finanzas/especial": "ed25519:exact",
    }
    assert match_custodian_subject(custodians, "datasets/censo") == "ed25519:root"
    assert match_custodian_subject(custodians, "datasets/finanzas/ppto") == "ed25519:fin"
    assert match_custodian_subject(custodians, "datasets/finanzas/especial") == "ed25519:exact"
    assert match_custodian_subject(custodians, "other/x") is None

    assert resolve_required_artifact_role("policy", None) == ROLE_GOVERNANCE_SIGNER
    assert resolve_required_artifact_role("access", {"resources": []}) == ROLE_OPS_SIGNER
    assert (
        resolve_required_artifact_role("access", {"resources": [{"access_kind": "cli-sandbox"}]})
        == ROLE_CLI_EXECUTOR_SIGNER
    )
    with pytest.raises(ValueError):
        resolve_required_artifact_role("access", None)
    with pytest.raises(ValueError):
        resolve_required_artifact_role("unknown", {})
    assert MinTrustProfile.PRODUCTION == "production"
