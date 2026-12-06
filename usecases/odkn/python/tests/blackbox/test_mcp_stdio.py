"""Black-box MCPServer stdio tests: anti-oracle equivalence, multi-dataset schema cache, & 32 KiB caps."""

from __future__ import annotations

import io
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from odkn import (
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    UNIFORM_MCP_ERROR_MESSAGE,
    MCPServer,
    NodeProviderOverride,
    NodeTrustConfig,
     sign_bundle_layers,
)
from tests.conftest import DeterministicKeyMaterial


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_mcp_stdio_session_wide_anti_oracle_on_restricted_and_malformed_index(
    tmp_path: Path,
    ed25519_keyring: dict[str, DeterministicKeyMaterial],
) -> None:
    km = ed25519_keyring["concept_signer"]
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    # 1. Mixed bundle in discovery mode (TLP:CLEAR ceiling, but contains a corrupted TLP:AMBER concept):
    # must set initialize.restricted == True AND return byte-identical UNIFORM_MCP_ERROR_MESSAGE
    # for both the degraded TLP:AMBER concept AND a non-existent concept ID!
    mixed = tmp_path / "mixed"
    _write(
        mixed / "index.md",
        '---\nokf_version: "0.3"\ntitle: Mixed\nx-odkn:\n  tlp_ceiling: "TLP:CLEAR"\n---\n',
    )
    _write(
        mixed / "datasets" / "secret_amber.md",
        '---\ntype: Dataset\ntitle: Secret\ntags:\n  - "TLP:AMBER"\n---\nSecret.\n',
    )
    _write(mixed / ".odkn" / "policy" / "datasets" / "secret_amber.policy.json", "{corrupted-json")

    err_buf = io.StringIO()
    srv_mixed = MCPServer(mixed, min_trust="discovery", now=now, err_writer=err_buf, allow_default_paths=False)
    reqs = (
        "{bad-json-line\n"
        "[1, 2, 3]\n"
        + "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/secret_amber"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/nonexistent"}},
                    }
                ),
            ]
        )
        + "\n"
    )
    out_buf = io.StringIO()
    srv_mixed.serve_stdio(io.StringIO(reqs), out_buf)
    resps = [json.loads(ln) for ln in out_buf.getvalue().strip().splitlines()]

    assert resps[0]["result"]["capabilities"]["experimental"]["odkn"]["restricted"] is True
    assert resps[1]["error"] == {"code": -32000, "message": UNIFORM_MCP_ERROR_MESSAGE}
    assert resps[2]["error"] == {"code": -32000, "message": UNIFORM_MCP_ERROR_MESSAGE}
    assert "malformed JSON line ignored" in err_buf.getvalue()
    assert "[id=2]" in err_buf.getvalue()

    # 2. Malformed index.md stays alive in MCPServer.__init__, reports restricted=True, and masks errors
    bad_idx = tmp_path / "bad_idx"
    _write(bad_idx / "index.md", "---\nunterminated: [1, 2\n")
    _write(bad_idx / "datasets" / "open.md", "---\ntype: Dataset\ntitle: Open\n---\n")
    srv_bad_idx = MCPServer(bad_idx, min_trust="discovery", now=now, allow_default_paths=False)
    init_bad = srv_bad_idx.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_bad["result"]["capabilities"]["experimental"]["odkn"]["restricted"] is True
    call_bad = srv_bad_idx.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/open"}},
        }
    )
    assert call_bad["error"]["message"] == UNIFORM_MCP_ERROR_MESSAGE

    # 3. Production signed TLP:AMBER bundle serves verified concept and masks missing concepts
    prod_dir = tmp_path / "prod_amber"
    _write(
        prod_dir / "index.md",
        '---\nokf_version: "0.3"\ntitle: Prod\nx-odkn:\n  did: "did:web:prod"\n  tlp_ceiling: "TLP:AMBER"\n---\n',
    )
    _write(
        prod_dir / "datasets" / "ok_amber.md",
        '---\ntype: Dataset\ntitle: OK\ntags:\n  - "TLP:AMBER"\n---\nAmber body.\n',
    )
    _write(
        prod_dir / ".odkn" / "access" / "datasets" / "ok_amber.access.json",
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/ok_amber",
                "resources": [
                    {
                        "id": "r0",
                        "access_kind": "tabular-descriptor",
                        "distribution_ref": "https://example.org/a.parquet",
                        "connector_id": "duckdb",
                        "max_bytes_hint": 100,
                    }
                ],
            }
        ),
    )
    _write(
        prod_dir / ".odkn" / "policy" / "datasets" / "ok_amber.policy.json",
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/ok_amber",
                "authoritative": False,
                "access_tier_hint": "L2",
                "client_guardrails": {"has_personal_data": False, "allow_external_llm_context": False},
            }
        ),
    )
    sign_bundle_layers(prod_dir, km.private_key, key_id=km.key_id, now=now)
    cfg = NodeTrustConfig(
        providers={
            "localpubkey": NodeProviderOverride(
                enabled=True,
                entity_type="institution",
                roles=[
                    ROLE_CONCEPT_SIGNER,
                    ROLE_BUNDLE_MAINTAINER,
                    ROLE_OPS_SIGNER,
                    ROLE_GOVERNANCE_SIGNER,
                ],
                public_keys=[km.key_id],
            )
        }
    )
    srv_prod = MCPServer(prod_dir, min_trust="production", node_config=cfg, now=now, allow_default_paths=False)
    assert srv_prod.handle_request(
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "list_concepts"}}
    )["result"]["concepts"] == ["datasets/ok_amber"]
    acc_ok = srv_prod.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "get_access_descriptor", "arguments": {"concept_id": "datasets/ok_amber"}},
        }
    )
    assert acc_ok["result"]["descriptor"]["concept_id"] == "datasets/ok_amber"
    pol_ok = srv_prod.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "get_governance_hint", "arguments": {"concept_id": "datasets/ok_amber"}},
        }
    )
    assert pol_ok["result"]["hint"]["access_tier_hint"] == "L2"


def test_mcp_multi_dataset_schema_markdown_production_cache_and_32kib_truncation(
    tmp_path: Path,
    samples_dir: Path,
    ed25519_keyring: dict[str, DeterministicKeyMaterial],
) -> None:
    km = ed25519_keyring["concept_signer"]
    now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)

    # 1. Sample bundle TLP high-water-mark join
    sample_copy = tmp_path / "presupuesto"
    shutil.copytree(samples_dir / "presupuesto_longitudinal", sample_copy)
    var_path = sample_copy / "variables" / "partida_codigo.md"
    var_path.write_text(
        var_path.read_text(encoding="utf-8").replace('"TLP:CLEAR"', '"TLP:GREEN"'),
        encoding="utf-8",
    )
    srv = MCPServer(sample_copy, min_trust="discovery", allow_default_paths=False)
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_schema_markdown", "arguments": {"concept_id": "datasets/presupuesto_2022_2024"}},
        }
    )
    assert resp["result"]["tlp"] == "TLP:GREEN"
    assert resp["result"]["allow_external_llm_context"] is False

    # 2. Multi-dataset signed bundle under `production`: unrelated Variable contract does NOT raise KeyError!
    multi = tmp_path / "multi_prod"
    _write(
        multi / "index.md",
        '---\nokf_version: "0.3"\ntitle: Multi\nx-odkn:\n  did: "did:web:multi"\n  tlp_ceiling: "TLP:AMBER"\n---\n',
    )
    _write(
        multi / "datasets" / "ds_a.md",
        '---\ntype: Dataset\ntitle: A\ntags: ["TLP:CLEAR"]\nx-odkn:\n'
        "  contracts:\n    - path: /contracts/a.schema.json\n---\n",
    )
    _write(
        multi / "datasets" / "ds_b.md",
        '---\ntype: Dataset\ntitle: B\ntags: ["TLP:CLEAR"]\nx-odkn:\n'
        "  contracts:\n    - path: /contracts/b.schema.json\n---\n",
    )
    _write(multi / "contracts" / "a.schema.json", json.dumps({"fields": [{"name": "col_a", "type": "string"}]}))
    _write(multi / "contracts" / "b.schema.json", json.dumps({"fields": [{"name": "col_b", "type": "string"}]}))
    _write(
        multi / "variables" / "var_a.md",
        '---\ntype: Variable\ntitle: Var A\ntags: ["TLP:GREEN"]\nresource: /contracts/a.schema.json#/fields/col_a\n---\n',
    )
    _write(
        multi / "variables" / "var_b.md",
        '---\ntype: Variable\ntitle: Var B\ntags: ["TLP:AMBER"]\nresource: /contracts/b.schema.json#/fields/col_b\n---\n',
    )
    sign_bundle_layers(multi, km.private_key, key_id=km.key_id, now=now)
    cfg = NodeTrustConfig(
        providers={
            "localpubkey": NodeProviderOverride(
                enabled=True,
                entity_type="institution",
                roles=[ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER],
                public_keys=[km.key_id],
            )
        }
    )
    srv_multi = MCPServer(multi, min_trust="production", node_config=cfg, now=now, allow_default_paths=False)
    r_cold = srv_multi.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_schema_markdown", "arguments": {"concept_id": "datasets/ds_a"}},
        }
    )
    assert "result" in r_cold, r_cold
    assert r_cold["result"]["tlp"] == "TLP:GREEN"
    assert "[var_a.md](/variables/var_a.md)" in r_cold["result"]["markdown"]

    # Chmod 0o000 on contracts/a.schema.json to prove warm cache hit does NOT re-open/read bytes from disk!
    a_contract_path = multi / "contracts" / "a.schema.json"
    a_contract_path.chmod(0o000)
    try:
        r_warm = srv_multi.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_schema_markdown", "arguments": {"concept_id": "datasets/ds_a"}},
            }
        )
        assert r_warm["result"] == r_cold["result"]
    finally:
        a_contract_path.chmod(0o644)

    # 3. 32 KiB aggregate observed_profile truncation on copy (without mutating cached get_trust_report)
    trunc_dir = tmp_path / "trunc_profiles"
    _write(trunc_dir / "index.md", '---\nokf_version: "0.3"\ntitle: T\n---\n')
    _write(trunc_dir / "datasets" / "demo.md", "---\ntype: Dataset\ntitle: Demo\n---\n")

    def _big_profile() -> dict[str, Any]:
        return {
            "profiled_at": "2026-12-03T10:00:00Z",
            "row_count": 100,
            "checks": [
                {"rule_id": f"chk-{i:02d}", "rule_ref": "rules/" + "r" * 200 + ".md", "status": "pass"}
                for i in range(42)
            ],
        }

    _write(
        trunc_dir / ".odkn" / "drift" / "datasets" / "demo.json",
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/demo",
                "evidence_class": "observed_attestation",
                "checked_at": "2026-12-03T10:00:00Z",
                "status": "ok",
                "distributions": [
                    {"target_ref": f"https://example.org/{i}.parquet", "status": "ok", "observed_profile": _big_profile()}
                    for i in range(4)
                ],
            }
        ),
    )
    _write(
        trunc_dir / ".odkn" / "drift" / "_run.json",
        json.dumps(
            {
                "run_at": "2026-12-03T11:30:00Z",
                "git_main_sha": "a" * 40,
                "concepts_checked": 1,
                "drifted_count": 0,
                "error_count": 0,
            }
        ),
    )
    srv_trunc = MCPServer(trunc_dir, min_trust="discovery", allow_default_paths=False)
    init_t = srv_trunc.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_t["result"]["capabilities"]["experimental"]["odkn"]["drift_heartbeat_at"] == "2026-12-03T11:30:00Z"

    gc_resp = srv_trunc.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/demo"}},
        }
    )
    gc_obs = gc_resp["result"]["report"]["observed_attestation"]
    assert gc_obs["observed_profiles_truncated"] is True
    tr_resp = srv_trunc.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "get_trust_report", "arguments": {"concept_id": "datasets/demo"}},
        }
    )
    assert "observed_profiles_truncated" not in tr_resp["result"]["observed_attestation"]

    # 4. Unknown method/tool (-32601), missing descriptors in discovery, and fail-closed __init__ on INDEX_SIG_INVALID
    assert srv_trunc.handle_request({"jsonrpc": "2.0", "id": 90, "method": "tools/list"})["result"]["tools"]
    assert srv_trunc.handle_request({"jsonrpc": "2.0", "id": 91, "method": "unknown/method"})["error"]["code"] == -32601
    assert (
        srv_trunc.handle_request(
            {"jsonrpc": "2.0", "id": 92, "method": "tools/call", "params": {"name": "no_such_tool"}}
        )["error"]["code"]
        == -32601
    )
    # Non-restricted discovery bundle returns descriptive errors on missing access/governance descriptors
    miss_acc = srv_trunc.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 93,
            "method": "tools/call",
            "params": {"name": "get_access_descriptor", "arguments": {"concept_id": "datasets/demo"}},
        }
    )
    assert miss_acc["error"]["code"] == -32000 and "access descriptor" in miss_acc["error"]["message"]
    miss_gov = srv_trunc.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 94,
            "method": "tools/call",
            "params": {"name": "get_governance_hint", "arguments": {"concept_id": "datasets/demo"}},
        }
    )
    assert miss_gov["error"]["code"] == -32000 and "governance hint" in miss_gov["error"]["message"]

    # Tampered index.md after signing causes MCPServer.__init__ to raise ValueError(INDEX_SIG_INVALID)
    (multi / "index.md").write_text("---\ntitle: Tampered\n---\n", encoding="utf-8")
    try:
        MCPServer(multi, min_trust="discovery", node_config=cfg, now=now, allow_default_paths=False)
        raise AssertionError("expected ValueError on INDEX_SIG_INVALID")
    except ValueError as exc:
        assert "INDEX_SIG_INVALID" in str(exc)
