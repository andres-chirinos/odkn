"""Tests for BundleVerifier (Verified Execution Plan), MCPServer hardening, packager, and CLI."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path

from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from odkn import (
    UNIFORM_MCP_ERROR_MESSAGE,
    BundleVerifier,
    MCPServer,
    NodeProviderOverride,
    NodeTrustConfig,
    pack_bundle_tar_gz,
    sign_artifact_ed25519,
    sign_concept_ed25519,
    sign_index_ed25519,
)
from odkn.attestation import sign_snapshot_ed25519
from odkn.cli import main as cli_main
from odkn.models import ROLE_BUNDLE_MAINTAINER, ROLE_CONCEPT_SIGNER, ROLE_GOVERNANCE_SIGNER, ROLE_OPS_SIGNER
from odkn.schemas import load_default_validator


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_signed_bundle(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    key_id = f"ed25519:{pub_hex}"
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    bdir = tmp_path / "bundle"
    _write(bdir / "index.md", """---
okf_version: "0.3"
title: Restricted Bundle
description: Restricted TLP:AMBER bundle
x-odkn:
  did: "did:web:example.org:restricted"
  tlp_ceiling: "TLP:AMBER"
---
# Restricted
""")
    _write(bdir / "datasets" / "ok_amber.md", """---
type: Dataset
title: Valid Amber
tags:
  - "TLP:AMBER"
x-odkn:
  distributions:
    - path: ../assets/sample.csv
      media_type: text/csv
---
Amber content.
""")
    _write(bdir / "assets" / "sample.csv", "id,val\n1,10\n")
    _write(bdir / ".odkn" / "access" / "datasets" / "ok_amber.access.json", json.dumps({
        "schema_version": "0.3",
        "concept_id": "datasets/ok_amber",
        "resources": [{
            "id": "r0",
            "access_kind": "tabular-descriptor",
            "distribution_ref": "assets/sample.csv",
            "connector_id": "duckdb-tabular",
            "max_bytes_hint": 1000,
        }],
    }))
    _write(bdir / ".odkn" / "policy" / "datasets" / "ok_amber.policy.json", json.dumps({
        "schema_version": "0.3",
        "concept_id": "datasets/ok_amber",
        "authoritative": False,
        "access_tier_hint": "L2",
        "client_guardrails": {"has_personal_data": False, "allow_external_llm_context": False},
    }))

    sign_index_ed25519(bdir, priv, key_id, now=now)
    sign_concept_ed25519(bdir, "datasets/ok_amber.md", priv, key_id, now=now)
    sign_artifact_ed25519(bdir, "datasets/ok_amber", "access", priv, key_id, now=now)
    sign_artifact_ed25519(bdir, "datasets/ok_amber", "policy", priv, key_id, now=now)
    sign_snapshot_ed25519(bdir, priv, key_id, now=now)

    all_roles = [ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER, ROLE_OPS_SIGNER, ROLE_GOVERNANCE_SIGNER]
    cfg = NodeTrustConfig(providers={
        "localpubkey": NodeProviderOverride(
            enabled=True,
            entity_type="individual",
            roles=all_roles,
            public_keys=[key_id],
        )
    })
    trust_yaml = tmp_path / "trust_providers.yaml"
    trust_yaml.write_text(
        f"providers:\n  localpubkey:\n    enabled: true\n    entity_type: individual\n"
        f"    roles: [{', '.join(all_roles)}]\n"
        f"    public_keys: [{key_id!r}]\n",
        encoding="utf-8",
    )
    return bdir, cfg, trust_yaml, now


def test_verified_execution_plan_schema_and_anti_toctou(tmp_path: Path) -> None:
    bdir, cfg, _, now = _make_signed_bundle(tmp_path)
    tar_path = pack_bundle_tar_gz(bdir, tmp_path / "bundle.tar.gz")

    verifier = BundleVerifier(tar_path, min_trust="production", node_config=cfg, now=now)
    plan = verifier.verify_concept("datasets/ok_amber")
    plan_dict = plan.to_dict()

    schema = load_default_validator("odkn-verify-result")
    assert list(schema.iter_errors(plan_dict)) == []
    assert plan.ok is True
    assert plan.effective_tlp == "TLP:AMBER"
    assert plan.restricted is True
    assert plan.allow_external_llm_context is False
    assert "datasets/ok_amber.md" in plan.verified_hashes
    assert "assets/sample.csv" in plan.verified_hashes
    assert plan.resolved_local_paths["../assets/sample.csv"] == "assets/sample.csv"
    assert plan.access_descriptor is not None
    assert plan.governance_hint is not None


def test_fail_closed_on_corrupted_policy_and_index_sig_invalid(tmp_path: Path) -> None:
    bdir, cfg, _, now = _make_signed_bundle(tmp_path)

    # Corrupt .policy.json (without snapshot.sig.json) -> must fail-closed even in discovery because bundle is TLP:AMBER.
    (bdir / ".odkn" / "attestations" / "snapshot.sig.json").unlink()
    _write(bdir / ".odkn" / "policy" / "datasets" / "ok_amber.policy.json", "{not-valid-json")
    v_corrupt = BundleVerifier(bdir, min_trust="discovery", node_config=cfg, now=now)
    plan = v_corrupt.verify_concept("datasets/ok_amber")
    assert plan.ok is False
    assert plan.access_descriptor is None
    assert plan.governance_hint is None
    assert "policy" in plan.degraded_layers

    # Tamper index.md -> INDEX_SIG_INVALID must fail-closed everywhere.
    _write(bdir / "index.md", "---\nokf_version: '0.3'\ntitle: Tampered\n---\n")
    v_bad_idx = BundleVerifier(bdir, min_trust="discovery", node_config=cfg, now=now)
    assert v_bad_idx.index_sig_invalid is True
    plan2 = v_bad_idx.verify_concept("datasets/ok_amber")
    assert plan2.ok is False
    assert "INDEX_SIG_INVALID" in plan2.error


def test_mcp_server_signaling_and_uniform_anti_oracle(tmp_path: Path) -> None:
    bdir, cfg, _, now = _make_signed_bundle(tmp_path)
    err_buf = io.StringIO()
    srv = MCPServer(bdir, min_trust="production", node_config=cfg, now=now, err_writer=err_buf)

    reqs = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/ok_amber"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/missing"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_governance_hint", "arguments": {"concept_id": "datasets/missing"}}}),
    ]) + "\n"
    out_buf = io.StringIO()
    srv.serve_stdio(io.StringIO(reqs), out_buf)
    resps = [json.loads(line) for line in out_buf.getvalue().strip().splitlines()]

    odkn_cap = resps[0]["result"]["capabilities"]["experimental"]["odkn"]
    assert odkn_cap == {
        "bundle_tlp_ceiling": "TLP:AMBER",
        "restricted": True,
        "snapshot_valid_end": "2027-01-02T12:00:00Z",
    }
    assert resps[1]["result"]["tlp"] == "TLP:AMBER"
    assert resps[1]["result"]["allow_external_llm_context"] is False
    assert resps[2]["error"]["message"] == UNIFORM_MCP_ERROR_MESSAGE
    assert resps[3]["error"]["message"] == UNIFORM_MCP_ERROR_MESSAGE
    assert err_buf.getvalue() != ""


def test_cli_verify_three_modes_and_validate_now(tmp_path: Path) -> None:
    bdir, _, trust_yaml, _ = _make_signed_bundle(tmp_path)
    runner = CliRunner()

    # One-shot --concept
    r1 = runner.invoke(cli_main, [
        "verify", str(bdir), "--concept", "datasets/ok_amber",
        "--min-trust", "production", "--trust-config", str(trust_yaml),
        "--now", "2026-12-03T12:00:00Z", "--json",
    ])
    assert r1.exit_code == 0, r1.output
    assert json.loads(r1.output)["ok"] is True

    # Batch --all
    r2 = runner.invoke(cli_main, [
        "verify", str(bdir), "--all",
        "--min-trust", "production", "--trust-config", str(trust_yaml),
        "--now", "2026-12-03T12:00:00Z", "--json",
    ])
    assert r2.exit_code == 0, r2.output
    arr = json.loads(r2.output)
    assert len(arr) == 1 and arr[0]["ok"] is True

    # Persistent NDJSON --stdin
    stdin_payload = (
        '{"id": 1, "concept_id": "datasets/ok_amber"}\n'
        '{"id": 2, "action": "reload"}\n'
        '{"id": 3, "concept_id": "datasets/does_not_exist"}\n'
    )
    r3 = runner.invoke(cli_main, [
        "verify", str(bdir), "--stdin",
        "--min-trust", "production", "--trust-config", str(trust_yaml),
        "--now", "2026-12-03T12:00:00Z", "--json",
    ], input=stdin_payload)
    assert r3.exit_code == 0, r3.output
    lines = [json.loads(line) for line in r3.output.strip().splitlines()]
    assert lines[0]["id"] == 1 and lines[0]["ok"] is True
    assert lines[1]["id"] == 2 and lines[1]["action"] == "reload"
    assert lines[2]["id"] == 3 and lines[2]["ok"] is False
