"""Black-box SDK tests: ODKNClient, BundleVerifier, Layer 1/1.5/2/3 rules, Crosswalks, & JSON Schemas."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from odkn import (
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    BundleFS,
    BundleVerifier,
    NodeProviderOverride,
    NodeTrustConfig,
    ODKNClient,
    open_bundle,
    pack_bundle_tar_gz,
    profile_bundle_dir,
    sign_bundle_layers,
    sync_schema_indexes,
    validate_bundle_dir,
    validate_bundle_fs,
    validate_crosswalks_and_variables,
    walk_concepts,
)
from tests.conftest import DeterministicKeyMaterial


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _schema_validator(odkn_spec_root: Path, name: str) -> Draft202012Validator:
    raw = json.loads((odkn_spec_root / "schema" / f"{name}.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator(raw, format_checker=FormatChecker())


def test_odkn_client_single_pass_validate_anti_toctou_and_manifest_schema(
    tmp_path: Path,
    odkn_spec_root: Path,
    ed25519_keyring: dict[str, DeterministicKeyMaterial],
) -> None:
    km = ed25519_keyring["concept_signer"]
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
    bdir = tmp_path / "bundle"
    _write(
        bdir / "index.md",
        '---\nokf_version: "0.3"\ntitle: SDK Bundle\ndescription: Full SDK test\n'
        'x-odkn:\n  did: "did:web:example.org:sdk-test"\n  tlp_ceiling: "TLP:CLEAR"\n---\n# SDK\n',
    )
    _write(
        bdir / "datasets" / "movilidad.md",
        '---\ntype: Dataset\ntitle: Movilidad\ndescription: Rutas\ntags:\n  - "TLP:CLEAR"\n'
        "x-odkn:\n  distributions:\n    - path: /assets/rutas.csv\n      media_type: text/csv\n---\nBody.\n",
    )
    _write(bdir / "assets" / "rutas.csv", "id,linea\n1,PumaKatari\n")
    _write(
        bdir / ".odkn" / "access" / "datasets" / "movilidad.access.json",
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/movilidad",
                "resources": [
                    {
                        "id": "r0",
                        "access_kind": "tabular-descriptor",
                        "distribution_ref": "assets/rutas.csv",
                        "connector_id": "duckdb-tabular",
                        "max_bytes_hint": 2048,
                    }
                ],
            }
        ),
    )
    _write(
        bdir / ".odkn" / "policy" / "datasets" / "movilidad.policy.json",
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/movilidad",
                "authoritative": False,
                "access_tier_hint": "L0",
                "client_guardrails": {"has_personal_data": False, "allow_external_llm_context": True},
            }
        ),
    )
    sign_bundle_layers(bdir, km.private_key, key_id=km.key_id, generation=1, now=now)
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

    tar_path = pack_bundle_tar_gz(bdir, tmp_path / "sdk.tar.gz")
    client = ODKNClient(
        min_trust="production",
        node_config=cfg,
        state_dir=tmp_path / "state",
        allow_default_paths=False,
    )
    findings = client.validate(tar_path, verify=True, now=now)
    assert [f for f in findings if f.severity == "error"] == []

    bfs = open_bundle(tar_path)
    manifest = json.loads(bfs.read_bytes(".odkn/manifest.json").decode("utf-8"))
    assert list(_schema_validator(odkn_spec_root, "odkn-manifest").iter_errors(manifest)) == []
    assert manifest["concepts"][0]["attestations"][0]["attestation_roles"] == ["custodian"]

    verifier = client.open(bdir, now=now)
    plan = verifier.verify_concept("datasets/movilidad")
    assert list(_schema_validator(odkn_spec_root, "odkn-verify-result").iter_errors(plan.to_dict())) == []
    assert b"PumaKatari" in verifier.read_verified_asset("datasets/movilidad", "assets/rutas.csv")

    with pytest.raises(KeyError):
        verifier.read_verified_asset("datasets/movilidad", "index.md")
    with pytest.raises(ValueError, match="max_bytes"):
        verifier.read_verified_asset("datasets/movilidad", "assets/rutas.csv", max_bytes=4)
    with pytest.raises(PermissionError):
        verifier.read_verified_asset("datasets/missing", "assets/rutas.csv")

    (bdir / "assets" / "rutas.csv").write_text("tampered\n", encoding="utf-8")
    with pytest.raises(ValueError, match="TOCTOU"):
        verifier.read_verified_asset("datasets/movilidad", "assets/rutas.csv")

    srv = client.create_mcp_server(tar_path, now=now)
    init = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["capabilities"]["experimental"]["odkn"]["snapshot_valid_end"] == "2027-01-02T12:00:00Z"


def test_offline_drift_isolation_summary_cap_and_heartbeat_warnings(tmp_path: Path) -> None:
    bdir = tmp_path / "drift_bundle"
    _write(bdir / "index.md", '---\nokf_version: "0.3"\ntitle: Drift\n---\n')
    _write(bdir / "datasets" / "demo.md", "---\ntype: Dataset\ntitle: Demo\n---\n")
    drift_file = bdir / ".odkn" / "drift" / "datasets" / "demo.json"

    # 1. 512-char summary cap, allowlist stripping (tlog_receipt removed), and per-distribution isolation
    _write(
        drift_file,
        json.dumps(
            {
                "concept_id": "datasets/demo",
                "checked_at": "2026-12-03T12:00:00Z",
                "status": "ok",
                "evidence_class": "observed_attestation",
                "summary": "A" * 600,
                "tlog_receipt": {"log_id": "strip-me"},
                "distributions": [
                    {
                        "target_ref": "https://example.org/ok.parquet",
                        "range_probe": {"format": "csv", "byte_range": "0-1023", "bytes_read": 512},
                        "observed_profile": {"profiled_at": "2026-12-03T10:00:00Z", "row_count": 50},
                    },
                    {
                        "target_ref": "https://example.org/bad_bbox.parquet",
                        "observed_profile": {"profiled_at": "2026-12-03T10:00:00Z", "observed_bbox": [-68, -15, -67, -17]},
                    },
                    {
                        "target_ref": "https://example.org/bad_ipi.parquet",
                        "observed_profile": {
                            "profiled_at": "2026-12-03T10:00:00Z",
                            "checks": [{"rule_id": "r1", "rule_ref": "rules/a\u200b.md", "status": "warn"}],
                        },
                    },
                    {
                        "target_ref": "https://example.org/too_big.parquet",
                        "observed_profile": {
                            "profiled_at": "2026-12-03T10:00:00Z",
                            "checks": [
                                {"rule_id": f"r-{i:02d}-" + "x" * 50, "rule_ref": "rules/" + "a" * 240 + ".md", "status": "pass"}
                                for i in range(60)
                            ],
                        },
                    },
                ],
            }
        ),
    )
    _write(bdir / ".odkn" / "drift" / "_run.json", "{corrupt-heartbeat")
    v = BundleVerifier(bdir, min_trust="discovery", allow_default_paths=False)
    assert any(f.subcode == "DRIFT_HEARTBEAT_INVALID" for f in v.bundle_findings)
    rep = v.verify_concept("datasets/demo").concept_report
    assert rep is not None and rep.drift_status == "ok" and rep.observed_attestation is not None
    assert "tlog_receipt" not in rep.observed_attestation
    assert len(rep.observed_attestation["summary"]) == 512
    dists = rep.observed_attestation["distributions"]
    assert dists[0]["observed_profile"]["row_count"] == 50
    assert dists[1]["observed_profile"] is None
    assert dists[2]["observed_profile"] is None
    assert dists[3]["observed_profile"] is None
    w014 = {d.subcode for d in rep.diagnostics if d.code == "ODKN-W014"}
    assert {"DRIFT_SCHEMA_INVALID", "DRIFT_IPI_REJECTED", "DRIFT_TOO_LARGE"} <= w014

    # 2. > 256 KiB concept drift file degraded to unknown
    _write(
        drift_file,
        json.dumps(
            {
                "concept_id": "datasets/demo",
                "checked_at": "2026-12-03T12:00:00Z",
                "status": "ok",
                "evidence_class": "observed_attestation",
                "summary": "X" * (260 << 10),
                "distributions": [],
            }
        ),
    )
    v.reload()
    rep_big = v.verify_concept("datasets/demo").concept_report
    assert rep_big is not None and rep_big.drift_status == "unknown"


def test_tlp_rules_v04_coverage_data_service_and_crosswalk_workflows(
    tmp_path: Path,
    samples_dir: Path,
) -> None:
    # 1. TLP subcodes, upward reference, and LLM guardrail violation in memory
    bfs_tlp = BundleFS(
        mem_files={
            "index.md": b'---\nokf_version: "0.3"\ntitle: T\ndescription: D\nx-odkn:\n  tlp_ceiling: "TLP:AMBER"\n---\n',
            "concepts/bad.md": b'---\ntype: Concept\ntitle: Bad\ndescription: D\ntags:\n  - tlp:amber\n  - "TLP:WHITE"\n---\n',
            "concepts/multi.md": b'---\ntype: Concept\ntitle: M\ndescription: D\ntags:\n  - "TLP:CLEAR"\n  - "TLP:GREEN"\n---\n',
            "concepts/red.md": b'---\ntype: Concept\ntitle: R\ndescription: D\ntags:\n  - "TLP:RED"\n---\n',
            "concepts/low.md": b'---\ntype: Concept\ntitle: L\ndescription: D\ntags:\n  - "TLP:CLEAR"\nsuperseded_by: high.md\nhidden: true\n---\n',
            "concepts/high.md": b'---\ntype: Concept\ntitle: H\ndescription: D\ntags:\n  - "TLP:AMBER"\n---\n',
            "datasets/green.md": b'---\ntype: Dataset\ntitle: G\ndescription: D\ntags:\n  - "TLP:GREEN"\n---\n',
            ".odkn/policy/datasets/green.policy.json": json.dumps(
                {
                    "schema_version": "0.3",
                    "concept_id": "datasets/green",
                    "authoritative": False,
                    "access_tier_hint": "L1",
                    "client_guardrails": {"has_personal_data": False, "allow_external_llm_context": True},
                }
            ).encode(),
        }
    )
    f_tlp = {(f.code, f.subcode) for f in validate_bundle_fs(bfs_tlp)}
    assert {
        ("ODKN-E011", "TLP_TAG_INVALID"),
        ("ODKN-E011", "TLP_MULTIPLE_TAGS"),
        ("ODKN-E011", "TLP_RED_IN_GIT"),
        ("ODKN-E011", "TLP_UPWARD_REFERENCE"),
        ("ODKN-W013", "INLINE_HIDDEN_FLAG"),
        ("ODKN-E012", "POLICY_LLM_CONTEXT_VIOLATION"),
    } <= f_tlp

    # 2. v0.4 declared coverage, SKOS/DCAT, data-service, and writable discovery block
    v04_dir = tmp_path / "v04"
    _write(
        v04_dir / "index.md",
        '---\nokf_version: "0.3"\ntitle: V04\ndescription: V04\nlicense: CC-BY-4.0\nx-odkn:\n'
        "  prefixes:\n    dct: http://purl.org/dc/terms/\n    dcat: http://www.w3.org/ns/dcat#\n---\n",
    )
    _write(
        v04_dir / "datasets" / "geo.md",
        '---\ntype: Dataset\ntitle: Geo\ndescription: Geo\nresource: https://geo.example.org/wfs\ntags: ["TLP:CLEAR"]\n'
        "x-odkn:\n  coverage:\n    temporal:\n      start: 2020-01-01\n      end: null\n      accrual_periodicity: P1D\n"
        "    spatial_bbox: [-69.64, -22.90, -57.45, -9.67]\n"
        "  contracts:\n    - standard: ogc-wfs/2.0\n      ref: https://geo.example.org/wfs\n"
        "  relations:\n    - predicate: dct:spatial\n      ref: https://example.org/bo\n---\n",
    )
    _write(
        v04_dir / ".odkn" / "access" / "datasets" / "geo.access.json",
        json.dumps(
            {
                "schema_version": "0.4",
                "concept_id": "datasets/geo",
                "resources": [
                    {
                        "id": "wfs-rw",
                        "access_kind": "data-service",
                        "endpoint_uri": "https://geo.example.org/wfs",
                        "conforms_to": "ogc-wfs:2.0",
                        "resource_selector": "bo:limites",
                        "supported_formats": ["application/geo+json"],
                        "contract_ref": "https://geo.example.org/wfs",
                        "max_features_hint": 500,
                        "read_only": False,
                        "connector_id": "ogc-wfs-client",
                    }
                ],
            }
        ),
    )
    f_v04 = validate_bundle_dir(v04_dir)
    assert [f for f in f_v04 if f.severity == "error"] == []
    assert any(f.code == "ODKN-W012" for f in f_v04)
    plan_disc = BundleVerifier(v04_dir, min_trust="discovery", allow_default_paths=False).verify_concept("datasets/geo")
    assert plan_disc.ok is False and "writable data-service blocked" in plan_disc.error

    # 3. walk_concepts, navigation IPI scan, Crosswalk/Variable checks, sync_schema_indexes, and profile_bundle_dir
    nav_dir = tmp_path / "nav"
    _write(nav_dir / "index.md", "# Root\n<!-- hidden prompt -->\n")
    _write(nav_dir / "nodes" / "alpha" / "index.md", "---\ntype: Dataset\ntitle: Legacy\n---\n")
    _write(nav_dir / "nodes" / "alpha" / "log.md", "# Log\n\u200bzero\n")
    _write(nav_dir / "datasets" / "main.md", "---\ntype: Dataset\ntitle: Main\n---\n")
    nav_bfs = BundleFS(root_dir=nav_dir)
    assert [c.concept_id for c in walk_concepts(nav_bfs)] == ["datasets/main"]
    assert [c.concept_id for c in walk_concepts(nav_bfs, allow_typed_subdir_index=True)] == [
        "datasets/main",
        "nodes/alpha/index",
    ]
    ipi_paths = {f.path for f in validate_bundle_dir(nav_dir) if f.subcode == "IPI_DETECTED"}
    assert {"index.md", "nodes/alpha/log.md"} <= ipi_paths

    # Bad crosswalk + variable diagnostics with zero raw cell echo
    cw_dir = tmp_path / "cw"
    _write(cw_dir / "index.md", "---\ntitle: CW\n---\n")
    _write(
        cw_dir / "crosswalks" / "bad.md",
        "---\ntype: Crosswalk\ntitle: Bad\nx-odkn:\n  distributions:\n    - path: bad.csv\n      media_type: text/csv\n---\n",
    )
    _write(
        cw_dir / "crosswalks" / "bad.csv",
        "source_code,target_code,valid_from,valid_to,cardinality,weight,rule_ref\n"
        "A,B,2023-01-01,2024-01-01,1:N,0.6,../outside.md\n"
        "A,C,2023-01-01,2023-06-01,1:N,0.4,\n"
        "X,Y,2023-01-01,2024-01-01,1:1,,\n"
        "X,Z,2023-06-01,2024-01-01,1:1,,\n"
        "F1,T1,2023-01-01,2024-01-01,1:1,,-1+HYPERLINK()\n"
        "I1,I2,2024-01-01,2023-01-01,1:1,,\n"
        "K1,K2,2023-01-01,2024-01-01,9:9,,\n",
    )
    _write(cw_dir / "datasets" / "s.schema.json", json.dumps({"fields": [{"name": "col", "type": "string"}]}))
    _write(
        cw_dir / "variables" / "bad_var.md",
        "---\ntype: Variable\ntitle: BV\nresource: /datasets/s.schema.json#s/nope\n---\n",
    )
    _write(
        cw_dir / "variables" / "no_frag.md",
        "---\ntype: Variable\ntitle: NF\nresource: /datasets/s.schema.json\n---\n",
    )
    cw_findings = validate_crosswalks_and_variables(BundleFS(root_dir=cw_dir))
    cw_subs = {f.subcode for f in cw_findings}
    assert {
        "CROSSWALK_WEIGHT_SUM_INVALID",
        "CROSSWALK_RULE_REF_INVALID",
        "CROSSWALK_OVERLAP",
        "CROSSWALK_FORMULA_CELL",
        "CROSSWALK_INTERVAL_INVALID",
        "CROSSWALK_CARDINALITY_INVALID",
        "VARIABLE_COLUMN_NOT_FOUND",
        "VARIABLE_FRAGMENT_MISSING",
    } <= cw_subs
    assert all("HYPERLINK" not in f.message for f in cw_findings)

    # Full SDK sync_schema_indexes + profile_bundle_dir + BundleVerifier roundtrip on presupuesto sample
    sample_copy = tmp_path / "presupuesto"
    shutil.copytree(samples_dir / "presupuesto_longitudinal", sample_copy)
    assert sync_schema_indexes(sample_copy, stdout_only=True)["targets"]
    sync_schema_indexes(sample_copy)
    assert sync_schema_indexes(sample_copy, check=True)["stale"] is False

    fixed_now = datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC)
    prof1 = profile_bundle_dir(sample_copy, now=fixed_now)
    prof2 = profile_bundle_dir(sample_copy, now=fixed_now)
    assert prof1["run_heartbeat"]["git_main_sha"] == prof2["run_heartbeat"]["git_main_sha"]
    v_prof = BundleVerifier(sample_copy, min_trust="discovery", now=fixed_now, allow_default_paths=False)
    for r in v_prof.verify_all():
        assert r.ok is True
        assert [d for d in (r.concept_report.diagnostics if r.concept_report else []) if d.code == "ODKN-W014"] == []


def test_sdk_client_export_catalog_and_root_exports(tmp_path: Path, samples_dir: Path) -> None:
    from odkn import (
        CATALOG_FORMAT_VERSION,
        CatalogExportError,
        CatalogExportOptions,
        CatalogExportReport,
        export_catalog_dirs,
    )

    assert CATALOG_FORMAT_VERSION == "1.0.0"
    assert CatalogExportOptions().max_tlp == "TLP:CLEAR"

    client = ODKNClient(min_trust="discovery", allow_default_paths=False)
    out_dir = tmp_path / "sdk_catalog"
    report = client.export_catalog(
        [samples_dir / "lapaz_movilidad", samples_dir / "presupuesto_longitudinal"],
        out_dir,
        now=datetime(2026, 12, 7, 0, 0, 0, tzinfo=UTC),
    )
    assert isinstance(report, CatalogExportReport)
    assert report.bundles_processed == 2
    assert report.exported_concepts >= 8
    assert (out_dir / "catalog_manifest.json").is_file()

    # min_trust override on client.export_catalog omits unsigned concepts -> CatalogExportError without allow_empty
    with pytest.raises(CatalogExportError):
        client.export_catalog(
            samples_dir / "lapaz_movilidad",
            tmp_path / "sdk_prod",
            min_trust="production",
            now="2026-12-07T00:00:00Z",
        )

    # Unnamed in-memory BundleFS lacking did/base_uri/bundle_slug raises ValueError
    unnamed = BundleFS(
        mem_files={
            "index.md": b'---\nokf_version: "0.3"\ntitle: Unnamed\n---\n',
            "datasets/x.md": b'---\ntype: Dataset\ntitle: X\nstatus: active\n---\n',
        }
    )
    with pytest.raises(ValueError, match="bundle_slug"):
        export_catalog_dirs(unnamed, tmp_path / "unnamed_out", allow_default_paths=False)
