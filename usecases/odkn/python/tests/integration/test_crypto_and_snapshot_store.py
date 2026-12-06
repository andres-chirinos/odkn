"""Integration tests for Ed25519 DSSE crypto, PEM loaders, ProviderRegistry, and anti-rollback."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PrivateFormat,
    PublicFormat,
)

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
from odkn.adapters.crypto_ed25519 import (
    ed25519_key_id,
    ed25519_public_pem_to_kid,
    load_ed25519_private_key_pem,
)
from odkn.adapters.yaml_parser import dump_trust_config_yaml
from odkn.domain.okf_rules import sha256_hex
from tests.conftest import DeterministicKeyMaterial


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_bundle(tmp_path: Path, *, with_did: bool = True) -> Path:
    bdir = tmp_path / "bundle"
    did_line = '  did: "did:web:example.org:test-bundle"\n' if with_did else ""
    _write(
        bdir / "index.md",
        f'---\nokf_version: "0.3"\ntitle: Test Bundle\ndescription: Security test bundle\n'
        f'x-odkn:\n{did_line}  tlp_ceiling: "TLP:CLEAR"\n---\n# Test\n',
    )
    _write(bdir / "datasets" / "item.md", "---\ntype: Dataset\ntitle: Item\n---\nBody.\n")
    return bdir


def test_node_trust_config_rejects_typo_and_strenum_yaml_roundtrip(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_trust.yaml"
    bad_yaml.write_text(
        "providers:\n  localpubkey:\n    enabled: true\n    revoked_keys: ['ed25519:abc']\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid node trust config"):
        load_node_trust_config(bad_yaml)

    # StrEnum values serialize cleanly without !!python/object/apply YAML tags
    good_yaml = tmp_path / "good_trust.yaml"
    dumped = dump_trust_config_yaml(
        {
            "providers": {
                "localpubkey": {
                    "enabled": True,
                    "entity_type": "institution",
                    "roles": [ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER],
                    "public_keys": ["ed25519:" + "aa" * 32],
                }
            }
        }
    )
    assert "!!python" not in dumped
    good_yaml.write_text(dumped, encoding="utf-8")
    loaded = load_node_trust_config(good_yaml)
    assert loaded.providers["localpubkey"].roles == ["concept_signer", "bundle_maintainer"]


def test_pem_loaders_passphrase_and_non_ed25519_rejection(
    ed25519_keyring: dict[str, DeterministicKeyMaterial],
) -> None:
    km = ed25519_keyring["concept_signer"]
    loaded_priv = load_ed25519_private_key_pem(km.private_pem)
    assert ed25519_key_id(loaded_priv) == km.key_id
    assert ed25519_public_pem_to_kid(km.public_pem) == km.key_id

    enc_pem = km.private_key.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        BestAvailableEncryption(b"pass-123"),
    )
    with pytest.raises(TypeError):
        load_ed25519_private_key_pem(enc_pem, passphrase=None)
    assert ed25519_key_id(load_ed25519_private_key_pem(enc_pem, passphrase=b"pass-123")) == km.key_id

    # Non-Ed25519 keys rejected
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_priv_pem = rsa_priv.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"x")
    )
    rsa_pub_pem = rsa_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError, match="Ed25519"):
        load_ed25519_private_key_pem(rsa_priv_pem, passphrase=b"x")
    with pytest.raises(ValueError, match="Ed25519"):
        ed25519_public_pem_to_kid(rsa_pub_pem)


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

    monkeypatch.setattr(metadata, "entry_points", lambda: _FakeEPs([_FakeEP("firmadigital")]))
    reg = ProviderRegistry()
    cfg = NodeTrustConfig(providers={"firmadigital": NodeProviderOverride(enabled=False)})
    assert reg.resolve("firmadigital", cfg) is None
    assert loaded_calls == []

    monkeypatch.setattr(metadata, "entry_points", lambda: _FakeEPs([_FakeEP("localpubkey")]))
    with pytest.raises(ValueError, match="shadow"):
        reg.resolve("localpubkey", NodeTrustConfig())

    monkeypatch.setattr(metadata, "entry_points", lambda: _FakeEPs([_FakeEP("dup"), _FakeEP("dup")]))
    cfg_dup = NodeTrustConfig(providers={"dup": NodeProviderOverride(enabled=True)})
    with pytest.raises(ValueError, match="duplicate"):
        reg.resolve("dup", cfg_dup)

    # Enabled valid custom entry_point loads and caches cleanly
    class _ValidCustomProv:
        provider_id = "custom_ep"

        def can_verify(self, entry: dict[str, Any]) -> bool:
            return True

        def verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]:
            return []

    class _WorkingEP:
        name = "custom_ep"

        def load(self) -> Any:
            return _ValidCustomProv

    reg_ep = ProviderRegistry(entry_points_fn=lambda: [_WorkingEP()])
    cfg_ep = NodeTrustConfig(providers={"custom_ep": NodeProviderOverride(enabled=True)})
    resolved_ep = reg_ep.resolve("custom_ep", cfg_ep)
    assert resolved_ep is not None and resolved_ep.provider_id == "custom_ep"
    assert reg_ep.resolve("custom_ep", cfg_ep) is resolved_ep

    # LocalPubKeyProvider defensive branches (missing envelope, bad base64, wrong sig, revoked key)
    lp = reg_ep.resolve("localpubkey", NodeTrustConfig())
    assert lp is not None
    dummy_ctx = VerificationContext(
        node_config=NodeTrustConfig(),
        provider_config=NodeProviderOverride(enabled=True, revoked=["ed25519:" + "00" * 32]),
        config=None,  # type: ignore[arg-type]
        now=datetime(2026, 12, 3, tzinfo=UTC),
        bundle=BundleFS(mem_files={}),
    )
    assert lp.verify({}, dummy_ctx)[0].raw_status == "invalid"
    assert lp.verify({"envelope": {"payloadType": "t", "payload": "!!!", "signatures": [{}]}}, dummy_ctx)[0].raw_status == "invalid"
    valid_payload = base64.b64encode(b'{"_type":"x"}').decode("ascii")
    assert (
        lp.verify(
            {
                "envelope": {
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": valid_payload,
                    "signatures": ["not-dict", {"keyid": "ed25519:bad", "sig": "!!!"}, {"keyid": "ed25519:" + "11" * 32, "sig": base64.b64encode(b"0" * 64).decode()}],
                }
            },
            dummy_ctx,
        )[0].raw_status
        == "invalid"
    )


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
            return [
                ProviderEvidence(
                    statement=stmt,
                    subject_id=self._subject,
                    raw_status="valid",
                    valid_until=self._valid_until,
                )
            ]

    sig_path = bdir / ".odkn" / "attestations" / "concepts" / "datasets" / "item.sig.json"
    _write(
        sig_path,
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/item",
                "attestations": [{"provider_id": "mockx509", "mediaType": "application/vc+jwt", "jwt": "dummy"}],
            }
        ),
    )

    cfg_untrusted = NodeTrustConfig(
        providers={
            "mockx509": NodeProviderOverride(
                enabled=True,
                entity_type="institution",
                roles=[ROLE_CONCEPT_SIGNER],
                allowed_subjects=["CN=OtherOrg"],
                trust_provider_verified=False,
                config={"ca_bundle": "/etc/ca.pem"},
            )
        }
    )
    res1 = verify_bundle_fs(
        BundleFS(root_dir=bdir),
        VerifyOptions(
            node_config=cfg_untrusted,
            min_trust="production",
            now=now,
            providers={"mockx509": _MockX509Provider()},
        ),
    )
    assert res1.reports["datasets/item"].crypto_verified is False

    cfg_trusted = NodeTrustConfig(
        providers={
            "mockx509": NodeProviderOverride(
                enabled=True,
                entity_type="institution",
                roles=[ROLE_CONCEPT_SIGNER],
                allowed_subjects=["CN=TestOrg"],
                config={"ca_bundle": "/etc/ca.pem"},
            )
        }
    )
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


def test_roles_duplicate_sigs_expiry_and_snapshot_anti_rollback(
    tmp_path: Path,
    ed25519_keyring: dict[str, DeterministicKeyMaterial],
) -> None:
    km = ed25519_keyring["concept_signer"]
    priv, kid = km.private_key, km.key_id
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    # 1. Empty roles + duplicate signature in envelope
    bdir1 = _make_bundle(tmp_path / "b1")
    sig_p = sign_concept_ed25519(bdir1, "datasets/item.md", priv, kid, now=now)
    cfg_empty_roles = NodeTrustConfig(
        providers={"localpubkey": NodeProviderOverride(enabled=True, entity_type="individual", roles=[], public_keys=[kid])}
    )
    res_empty = verify_bundle_fs(
        BundleFS(root_dir=bdir1),
        VerifyOptions(node_config=cfg_empty_roles, min_trust="production", now=now),
    )
    assert any(d.subcode == "SIGNER_UNAUTHORIZED" for d in res_empty.reports["datasets/item"].diagnostics)

    doc = json.loads(sig_p.read_text(encoding="utf-8"))
    sigs = doc["attestations"][0]["envelope"]["signatures"]
    sigs.append(dict(sigs[0]))
    sig_p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    cfg_ok = NodeTrustConfig(
        providers={
            "localpubkey": NodeProviderOverride(
                enabled=True, entity_type="individual", roles=[ROLE_CONCEPT_SIGNER], public_keys=[kid]
            )
        }
    )
    res_dup = verify_bundle_fs(
        BundleFS(root_dir=bdir1),
        VerifyOptions(node_config=cfg_ok, min_trust="production", now=now),
    )
    assert any(d.subcode == "SIG_DUPLICATE_ENVELOPE" for d in res_dup.reports["datasets/item"].diagnostics)
    assert res_dup.reports["datasets/item"].crypto_verified is False

    # 2. SIG_EXPIRED warning in discovery vs. error in production + index.sig.json kind check
    bdir_exp = _make_bundle(tmp_path / "b_exp")
    sign_concept_ed25519(bdir_exp, "datasets/item.md", priv, kid, now=now - timedelta(days=5), expires_at=now)
    sign_index_ed25519(bdir_exp, priv, kid, now=now)
    cfg_exp = NodeTrustConfig(
        providers={
            "localpubkey": NodeProviderOverride(
                enabled=True,
                entity_type="individual",
                roles=[ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER],
                public_keys=[kid],
            )
        }
    )
    r_disc = verify_bundle_fs(
        BundleFS(root_dir=bdir_exp), VerifyOptions(node_config=cfg_exp, min_trust="discovery", now=now)
    )
    assert any(
        d.code == "ODKN-W008" and d.subcode == "SIG_EXPIRED" for d in r_disc.reports["datasets/item"].diagnostics
    )
    r_prod = verify_bundle_fs(
        BundleFS(root_dir=bdir_exp), VerifyOptions(node_config=cfg_exp, min_trust="production", now=now)
    )
    assert any(
        d.code == "ODKN-E007" and d.subcode == "SIG_EXPIRED" for d in r_prod.reports["datasets/item"].diagnostics
    )
    idx_doc = json.loads((bdir_exp / ".odkn" / "attestations" / "index.sig.json").read_text(encoding="utf-8"))
    assert idx_doc["kind"] == "index"
    payload = json.loads(base64.b64decode(idx_doc["attestation"]["envelope"]["payload"]))
    assert payload["_type"] == "https://in-toto.io/Statement/v1"

    # 3. Snapshot missing did, anti-rollback, equivocation, and strip detection
    b_nodid = _make_bundle(tmp_path / "nodid", with_did=False)
    with pytest.raises(ValueError, match="x-odkn.did"):
        sign_snapshot_ed25519(b_nodid, priv, kid, now=now)

    bdir_snap = _make_bundle(tmp_path / "withdid", with_did=True)
    sign_bundle_layers(bdir_snap, priv, key_id=kid, generation=2, now=now)
    cfg_all = NodeTrustConfig(
        providers={
            "localpubkey": NodeProviderOverride(
                enabled=True,
                entity_type="individual",
                roles=[ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER, ROLE_OPS_SIGNER, ROLE_GOVERNANCE_SIGNER],
                public_keys=[kid],
            )
        }
    )
    state_dir = tmp_path / "state"

    res_g2 = verify_bundle_fs(
        BundleFS(root_dir=bdir_snap),
        VerifyOptions(node_config=cfg_all, min_trust="production", now=now, state_dir=state_dir),
    )
    assert res_g2.snapshot_invalid is False and res_g2.snapshot_valid_end is not None

    sign_snapshot_ed25519(bdir_snap, priv, kid, generation=2, now=now + timedelta(seconds=5))
    res_eq = verify_bundle_fs(
        BundleFS(root_dir=bdir_snap),
        VerifyOptions(node_config=cfg_all, min_trust="production", now=now + timedelta(seconds=5), state_dir=state_dir),
    )
    assert res_eq.snapshot_invalid is True
    assert any(f.subcode == "SIG_ROLLBACK_DETECTED" for f in res_eq.bundle_findings)

    sign_snapshot_ed25519(bdir_snap, priv, kid, generation=1, now=now + timedelta(seconds=10))
    res_rb = verify_bundle_fs(
        BundleFS(root_dir=bdir_snap),
        VerifyOptions(node_config=cfg_all, min_trust="production", now=now + timedelta(seconds=10), state_dir=state_dir),
    )
    assert res_rb.snapshot_invalid is True
    assert any(f.subcode == "SIG_ROLLBACK_DETECTED" for f in res_rb.bundle_findings)

    (bdir_snap / ".odkn" / "attestations" / "snapshot.sig.json").unlink()
    res_strip = verify_bundle_fs(
        BundleFS(root_dir=bdir_snap),
        VerifyOptions(node_config=cfg_all, min_trust="production", now=now + timedelta(seconds=15), state_dir=state_dir),
    )
    assert res_strip.snapshot_invalid is True
    assert any(f.subcode == "SIG_ROLLBACK_DETECTED" for f in res_strip.bundle_findings)
