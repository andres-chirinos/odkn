"""Security & protocol tests: schema sync, ProviderRegistry, authority inversion, roles, and snapshot anti-rollback."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from odkn import (
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    BundleFS,
    NodeProviderOverride,
    NodeTrustConfig,
    ProviderEvidence,
    ProviderRegistry,
    VerificationContext,
    VerifyOptions,
    load_node_trust_config,
    sign_bundle_layers,
    sign_concept_ed25519,
    sign_index_ed25519,
    sign_snapshot_ed25519,
    verify_bundle_fs,
)
from odkn.attestation import ed25519_key_id, sha256_hex
from odkn.schemas import SCHEMA_NAMES, default_schema_dir, load_default_validator


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_bundle(tmp_path: Path, *, with_did: bool = True) -> Path:
    bdir = tmp_path / "bundle"
    did_line = '  did: "did:web:example.org:test-bundle"\n' if with_did else ""
    _write(bdir / "index.md", f"""---
okf_version: "0.3"
title: Test Bundle
description: Security test bundle
x-odkn:
{did_line}  tlp_ceiling: "TLP:CLEAR"
---
# Test
""")
    _write(bdir / "datasets" / "item.md", """---
type: Dataset
title: Item
---
Body.
""")
    return bdir


def test_schemas_in_sync() -> None:
    """Verify byte-for-byte parity between usecases/odkn/schema/ and src/odkn/_schemas/."""
    canonical_dir = default_schema_dir()
    packaged_dir = Path(__file__).resolve().parents[1] / "src" / "odkn" / "_schemas"
    canonical_files = sorted(p.name for p in canonical_dir.glob("*.schema.json"))
    packaged_files = sorted(p.name for p in packaged_dir.glob("*.schema.json"))
    assert canonical_files == packaged_files
    assert len(canonical_files) == 10
    for name in canonical_files:
        assert (canonical_dir / name).read_bytes() == (packaged_dir / name).read_bytes()
    for active in SCHEMA_NAMES:
        assert load_default_validator(active) is not None


def test_node_trust_config_rejects_typo_fail_closed(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_trust.yaml"
    bad_yaml.write_text(
        "providers:\n  localpubkey:\n    enabled: true\n    revoked_keys: ['ed25519:abc']\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid node trust config"):
        load_node_trust_config(bad_yaml)


def test_provider_registry_lazy_loading_and_shadowing_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded_calls: list[str] = []

    class _FakeEP:
        def __init__(self, name: str) -> None:
            self.name = name

        def load(self) -> Any:
            loaded_calls.append(self.name)
            return None

    class _FakeEPs:
        def __init__(self, items: list[_FakeEP]) -> None:
            self._items = items

        def select(self, *, group: str) -> list[_FakeEP]:
            return self._items if group == "odkn.providers" else []

    # 1. Disabled external provider must NEVER invoke ep.load().
    monkeypatch.setattr(metadata, "entry_points", lambda: _FakeEPs([_FakeEP("firmadigital")]))
    reg = ProviderRegistry()
    cfg = NodeTrustConfig(providers={"firmadigital": NodeProviderOverride(enabled=False)})
    assert reg.resolve("firmadigital", cfg) is None
    assert loaded_calls == []

    # 2. External entry_point attempting to shadow reserved 'localpubkey' fails closed.
    monkeypatch.setattr(metadata, "entry_points", lambda: _FakeEPs([_FakeEP("localpubkey")]))
    with pytest.raises(ValueError, match="shadow"):
        reg.resolve("localpubkey", NodeTrustConfig())

    # 3. Duplicate entry_points for same provider_id fail closed.
    monkeypatch.setattr(metadata, "entry_points", lambda: _FakeEPs([_FakeEP("dup"), _FakeEP("dup")]))
    cfg_dup = NodeTrustConfig(providers={"dup": NodeProviderOverride(enabled=True)})
    with pytest.raises(ValueError, match="duplicate"):
        reg.resolve("dup", cfg_dup)


def test_authority_inversion_and_naive_datetime_rejected(tmp_path: Path) -> None:
    bdir = _make_bundle(tmp_path)
    md_hash = sha256_hex((bdir / "datasets" / "item.md").read_bytes())
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    class _MockX509Provider:
        provider_id = "mockx509"

        def __init__(self, valid_until: datetime | None = None, subject: str = "CN=TestOrg") -> None:
            self._valid_until = valid_until
            self._subject = subject

        def can_verify(self, entry: dict[str, Any]) -> bool:
            return entry.get("provider_id") == "mockx509"

        def verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]:
            assert ctx.config.get("ca_bundle") == "/etc/ca.pem"
            stmt = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "datasets/item.md", "digest": {"sha256": md_hash}}],
                "predicateType": "https://odkn.org/attestation/v0.3",
                "predicate": {"generation": 1, "provider_id": "mockx509"},
            }
            return [ProviderEvidence(
                statement=stmt,
                subject_id=self._subject,
                raw_status="valid",
                valid_until=self._valid_until,
            )]

    sig_path = bdir / ".odkn" / "attestations" / "concepts" / "datasets" / "item.sig.json"
    _write(sig_path, json.dumps({
        "schema_version": "0.3",
        "concept_id": "datasets/item",
        "attestations": [{"provider_id": "mockx509", "mediaType": "application/vc+jwt", "jwt": "dummy"}],
    }))

    # Untrusted subject (not in allowed_subjects and trust_provider_verified=False) -> cannot escalate.
    cfg_untrusted = NodeTrustConfig(providers={
        "mockx509": NodeProviderOverride(
            enabled=True,
            entity_type="institution",
            roles=[ROLE_CONCEPT_SIGNER],
            allowed_subjects=["CN=OtherOrg"],
            trust_provider_verified=False,
            config={"ca_bundle": "/etc/ca.pem"},
        )
    })
    res1 = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(node_config=cfg_untrusted, min_trust="production", now=now, providers={"mockx509": _MockX509Provider()}),
    )
    assert res1.reports["datasets/item"].crypto_verified is False

    # Allowed subject -> entity_type comes from NodeTrustConfig ("institution").
    cfg_trusted = NodeTrustConfig(providers={
        "mockx509": NodeProviderOverride(
            enabled=True,
            entity_type="institution",
            roles=[ROLE_CONCEPT_SIGNER],
            allowed_subjects=["CN=TestOrg"],
            config={"ca_bundle": "/etc/ca.pem"},
        )
    })
    res2 = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(
            node_config=cfg_trusted,
            min_trust="production",
            now=now,
            providers={"mockx509": _MockX509Provider(valid_until=now + timedelta(days=5))},
        ),
    )
    rep2 = res2.reports["datasets/item"]
    assert rep2.crypto_verified is True
    assert rep2.crypto_tier == "institution-signed"
    assert rep2.verified_attributions[0].valid_until == "2026-12-08T12:00:00Z"

    # Naive valid_until rejected fail-closed.
    naive_dt = datetime(2026, 12, 8, 12, 0, 0)
    res3 = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(
            node_config=cfg_trusted,
            min_trust="production",
            now=now,
            providers={"mockx509": _MockX509Provider(valid_until=naive_dt)},
        ),
    )
    assert res3.reports["datasets/item"].crypto_verified is False


def test_empty_roles_fail_closed_and_duplicate_signatures_in_envelope(tmp_path: Path) -> None:
    bdir = _make_bundle(tmp_path)
    priv = Ed25519PrivateKey.generate()
    kid = ed25519_key_id(priv)
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    sig_p = sign_concept_ed25519(bdir, "datasets/item.md", priv, kid, now=now)

    # 1. roles == [] must fail-closed with SIGNER_UNAUTHORIZED.
    cfg_empty_roles = NodeTrustConfig(providers={
        "localpubkey": NodeProviderOverride(enabled=True, entity_type="individual", roles=[], public_keys=[kid])
    })
    res_empty = verify_bundle_fs(BundleFS(root_dir=bdir), VerifyOptions(node_config=cfg_empty_roles, min_trust="production", now=now))
    assert any(d.subcode == "SIGNER_UNAUTHORIZED" for d in res_empty.reports["datasets/item"].diagnostics)
    assert res_empty.reports["datasets/item"].crypto_verified is False

    # 2. Duplicate signature inside envelope.signatures[] -> SIG_DUPLICATE_ENVELOPE poisons crypto_verified.
    doc = json.loads(sig_p.read_text(encoding="utf-8"))
    sigs = doc["attestations"][0]["envelope"]["signatures"]
    sigs.append(dict(sigs[0]))
    sig_p.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    cfg_ok = NodeTrustConfig(providers={
        "localpubkey": NodeProviderOverride(
            enabled=True, entity_type="individual", roles=[ROLE_CONCEPT_SIGNER], public_keys=[kid],
        )
    })
    res_dup = verify_bundle_fs(BundleFS(root_dir=bdir), VerifyOptions(node_config=cfg_ok, min_trust="production", now=now))
    assert any(d.subcode == "SIG_DUPLICATE_ENVELOPE" for d in res_dup.reports["datasets/item"].diagnostics)
    assert res_dup.reports["datasets/item"].crypto_verified is False


def test_snapshot_anti_rollback_equivocation_and_missing_did(tmp_path: Path) -> None:
    priv = Ed25519PrivateKey.generate()
    kid = ed25519_key_id(priv)
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    # Missing did & base_uri -> fail-closed ValueError.
    b_nodid = _make_bundle(tmp_path / "nodid", with_did=False)
    with pytest.raises(ValueError, match="x-odkn.did"):
        sign_snapshot_ed25519(b_nodid, priv, kid, now=now)

    bdir = _make_bundle(tmp_path / "withdid", with_did=True)
    sign_bundle_layers(bdir, priv, key_id=kid, generation=2, now=now)
    cfg = NodeTrustConfig(providers={
        "localpubkey": NodeProviderOverride(
            enabled=True,
            entity_type="individual",
            roles=[ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER, ROLE_OPS_SIGNER, ROLE_GOVERNANCE_SIGNER],
            public_keys=[kid],
        )
    })
    state_dir = tmp_path / "state"

    # Generation 2 accepted and persisted.
    res_g2 = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(node_config=cfg, min_trust="production", now=now, state_dir=state_dir),
    )
    assert res_g2.snapshot_invalid is False
    assert res_g2.snapshot_valid_end is not None

    # Equivocation at same generation 2 with different snapshot bytes -> SIG_ROLLBACK_DETECTED.
    sign_snapshot_ed25519(bdir, priv, kid, generation=2, now=now + timedelta(seconds=5))
    res_eq = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(node_config=cfg, min_trust="production", now=now + timedelta(seconds=5), state_dir=state_dir),
    )
    assert res_eq.snapshot_invalid is True
    assert any(f.subcode == "SIG_ROLLBACK_DETECTED" for f in res_eq.bundle_findings)

    # Rollback to generation 1 -> SIG_ROLLBACK_DETECTED.
    sign_snapshot_ed25519(bdir, priv, kid, generation=1, now=now + timedelta(seconds=10))
    res_rb = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(node_config=cfg, min_trust="production", now=now + timedelta(seconds=10), state_dir=state_dir),
    )
    assert res_rb.snapshot_invalid is True
    assert any(f.subcode == "SIG_ROLLBACK_DETECTED" for f in res_rb.bundle_findings)

    # Stripping snapshot.sig.json after state recorded -> SIG_ROLLBACK_DETECTED.
    (bdir / ".odkn" / "attestations" / "snapshot.sig.json").unlink()
    res_strip = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(node_config=cfg, min_trust="production", now=now + timedelta(seconds=15), state_dir=state_dir),
    )
    assert res_strip.snapshot_invalid is True
    assert any(f.subcode == "SIG_ROLLBACK_DETECTED" for f in res_strip.bundle_findings)


def test_sig_expired_warning_in_discovery_and_error_in_production(tmp_path: Path) -> None:
    bdir = _make_bundle(tmp_path)
    priv = Ed25519PrivateKey.generate()
    kid = ed25519_key_id(priv)
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    sign_concept_ed25519(bdir, "datasets/item.md", priv, kid, now=now - timedelta(days=5), expires_at=now)
    sign_index_ed25519(bdir, priv, kid, now=now)
    cfg = NodeTrustConfig(providers={
        "localpubkey": NodeProviderOverride(
            enabled=True, entity_type="individual", roles=[ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER], public_keys=[kid],
        )
    })

    # Boundary now >= expires_at: warning in discovery, error in production.
    r_disc = verify_bundle_fs(BundleFS(root_dir=bdir), VerifyOptions(node_config=cfg, min_trust="discovery", now=now))
    assert any(d.code == "ODKN-W008" and d.subcode == "SIG_EXPIRED" for d in r_disc.reports["datasets/item"].diagnostics)

    r_prod = verify_bundle_fs(BundleFS(root_dir=bdir), VerifyOptions(node_config=cfg, min_trust="production", now=now))
    assert any(d.code == "ODKN-E007" and d.subcode == "SIG_EXPIRED" for d in r_prod.reports["datasets/item"].diagnostics)
    assert r_prod.reports["datasets/item"].crypto_verified is False

    # Verify index.sig.json contains "kind": "index"
    idx_doc = json.loads((bdir / ".odkn" / "attestations" / "index.sig.json").read_text(encoding="utf-8"))
    assert idx_doc["kind"] == "index"
    # Verify base64 payload decodes cleanly
    payload = json.loads(base64.b64decode(idx_doc["attestation"]["envelope"]["payload"]))
    assert payload["_type"] == "https://in-toto.io/Statement/v1"
