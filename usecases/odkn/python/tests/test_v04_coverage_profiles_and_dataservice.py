"""Comprehensive unit and integration tests for ODKN v0.4 additive extensions.

Covers:
- Layer 1 declared coverage (x-odkn.coverage), native YAML date normalization,
  RECOMMENDED_SKOS (dct:spatial/dct:conformsTo/dcat:theme), and hybrid data contracts.
- Layer 1.5 observed_profile in .odkn/drift/, per-distribution isolation, ODKN-W014
  diagnostics (DRIFT_TOO_LARGE, DRIFT_IPI_REJECTED, DRIFT_SCHEMA_INVALID,
  DRIFT_HEARTBEAT_INVALID), _run.json heartbeat, and MCP 32 KiB aggregate truncation.
- Layer 2 v0.4 capabilities and data-service (GeoServer WFS / CKAN DataStore),
  schema_version 0.3 gating, ODKN-E003 refs, ODKN-W012 + discovery blocking for
  read_only: false, and v0.3 backwards compatibility.
- DDD Glossary (usecases/odkn/GLOSSARY.md) OKF v0.3 parsing and enum parity.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from odkn import (
    BundleVerifier,
    MCPServer,
    ValidationOptions,
    parse_document,
    validate_bundle_dir,
)

ODKN_ROOT = Path(__file__).resolve().parents[2]


def _write_minimal_bundle(
    root: Path,
    *,
    concept_body: str,
    index_extra: str = "",
    concept_id: str = "datasets/demo",
    access_doc: dict[str, Any] | None = None,
    drift_doc: dict[str, Any] | None = None,
    run_heartbeat: dict[str, Any] | str | None = None,
) -> Path:
    index_md = (
        "---\n"
        'okf_version: "0.3"\n'
        "title: Demo Bundle\n"
        "description: Test bundle for ODKN v0.4.\n"
        "license: CC-BY-4.0\n"
        "x-odkn:\n"
        "  base_uri: https://example.org/odkn/\n"
        "  prefixes:\n"
        "    dct: http://purl.org/dc/terms/\n"
        "    dcat: http://www.w3.org/ns/dcat#\n"
        "    ex: https://example.org/ns/\n"
        "  trust_policy: gradual\n"
        f"{index_extra}"
        "---\n\n# Demo Bundle\n"
    )
    (root / "index.md").write_text(index_md, encoding="utf-8")

    cpath = root / f"{concept_id}.md"
    cpath.parent.mkdir(parents=True, exist_ok=True)
    cpath.write_text(concept_body, encoding="utf-8")

    if access_doc is not None:
        apath = root / ".odkn" / "access" / f"{concept_id}.access.json"
        apath.parent.mkdir(parents=True, exist_ok=True)
        apath.write_text(json.dumps(access_doc, indent=2), encoding="utf-8")

    if drift_doc is not None:
        dpath = root / ".odkn" / "drift" / f"{concept_id}.json"
        dpath.parent.mkdir(parents=True, exist_ok=True)
        dpath.write_text(json.dumps(drift_doc, indent=2), encoding="utf-8")

    if run_heartbeat is not None:
        rpath = root / ".odkn" / "drift" / "_run.json"
        rpath.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(run_heartbeat, str):
            rpath.write_text(run_heartbeat, encoding="utf-8")
        else:
            rpath.write_text(json.dumps(run_heartbeat, indent=2), encoding="utf-8")

    return root


# ---------------------------------------------------------------------------
# 1. Layer 1: Declared Coverage, SKOS/DCAT Relations, & Hybrid Data Contracts
# ---------------------------------------------------------------------------


def test_coverage_native_yaml_dates_and_null_end(tmp_path: Path) -> None:
    concept = (
        "---\n"
        "type: Dataset\n"
        "title: Registros Aduana\n"
        "description: Dataset acumulativo sin fecha de fin.\n"
        "resource: https://example.org/data/aduana.parquet\n"
        'tags: ["TLP:CLEAR"]\n'
        "x-odkn:\n"
        "  distributions:\n"
        "    - ref: https://example.org/data/aduana.parquet\n"
        "      media_type: application/vnd.apache.parquet\n"
        "  coverage:\n"
        "    temporal:\n"
        "      start: 2020-01-01\n"
        "      end: null\n"
        "      accrual_periodicity: P1D\n"
        "    spatial_bbox: [-69.64, -22.90, -57.45, -9.67]\n"
        "---\n\n# Registros Aduana\n"
    )
    _write_minimal_bundle(tmp_path, concept_body=concept)
    findings = validate_bundle_dir(tmp_path)
    assert findings == []


def test_coverage_invalid_bbox_and_temporal_order(tmp_path: Path) -> None:
    concept = (
        "---\n"
        "type: Dataset\n"
        "title: Cobertura Rota\n"
        "description: Fechas invertidas y bbox fuera de rango.\n"
        "resource: https://example.org/data/bad.csv\n"
        'tags: ["TLP:CLEAR"]\n'
        "x-odkn:\n"
        "  coverage:\n"
        "    temporal:\n"
        "      start: 2026-06-01\n"
        "      end: 2025-01-01\n"
        "    spatial_bbox: [-200.0, -10.0, -60.0, -15.0]\n"
        "---\n\n# Cobertura Rota\n"
    )
    _write_minimal_bundle(tmp_path, concept_body=concept)
    findings = validate_bundle_dir(tmp_path)
    subcodes = {(f.code, f.subcode) for f in findings}
    assert ("ODKN-E002", "COVERAGE_INVALID") in subcodes


def test_coverage_rejected_in_index_md(tmp_path: Path) -> None:
    concept = (
        "---\n"
        "type: Dataset\n"
        "title: Demo\n"
        "description: Valid concept.\n"
        "resource: https://example.org/data/demo.csv\n"
        'tags: ["TLP:CLEAR"]\n'
        "---\n\n# Demo\n"
    )
    _write_minimal_bundle(
        tmp_path,
        concept_body=concept,
        index_extra="  coverage:\n    spatial_bbox: [-68.0, -17.0, -67.0, -16.0]\n",
    )
    findings = validate_bundle_dir(tmp_path)
    assert any(f.path == "index.md" and f.code == "ODKN-E002" for f in findings)


def test_dct_spatial_and_hybrid_data_contracts_no_warnings(tmp_path: Path) -> None:
    concept = (
        "---\n"
        "type: Dataset\n"
        "title: GeoBolivia Catálogo\n"
        "description: Concepto híbrido de datos con WFS y OpenAPI.\n"
        "resource: https://geo.example.org/wfs\n"
        'tags: ["TLP:CLEAR"]\n'
        "x-odkn:\n"
        "  contracts:\n"
        "    - standard: ogc-wfs/2.0\n"
        "      ref: https://geo.example.org/wfs?request=GetCapabilities\n"
        "    - standard: openapi/3.1\n"
        "      ref: https://geo.example.org/openapi.json\n"
        "    - standard: ckan/3.0\n"
        "      ref: https://datos.example.org/api/3/action/package_show?id=demo\n"
        "  relations:\n"
        "    - predicate: dct:spatial\n"
        "      ref: https://example.org/geo/bolivia\n"
        "    - predicate: dct:conformsTo\n"
        "      ref: https://example.org/specs/iso-19115\n"
        "    - predicate: dcat:theme\n"
        "      ref: https://example.org/themes/geografia\n"
        "---\n\n# GeoBolivia Catálogo\n"
    )
    _write_minimal_bundle(tmp_path, concept_body=concept)
    findings = validate_bundle_dir(tmp_path)
    assert findings == []


# ---------------------------------------------------------------------------
# 2. Layer 1.5: observed_profile, isolation, ODKN-W014, heartbeat, & MCP cap
# ---------------------------------------------------------------------------


def _base_concept_md() -> str:
    return (
        "---\n"
        "type: Dataset\n"
        "title: Demo Observado\n"
        "description: Dataset con perfil observado en drift.\n"
        "resource: https://example.org/data/a.parquet\n"
        'tags: ["TLP:CLEAR"]\n'
        "x-odkn:\n"
        "  distributions:\n"
        "    - ref: https://example.org/data/a.parquet\n"
        "      media_type: application/vnd.apache.parquet\n"
        "    - ref: https://example.org/data/b.parquet\n"
        "      media_type: application/vnd.apache.parquet\n"
        "---\n\n# Demo Observado\n"
    )


def _make_drift_doc(distributions: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": "0.3",
        "concept_id": "datasets/demo",
        "evidence_class": "observed_attestation",
        "checked_at": "2026-12-03T10:00:00Z",
        "status": "ok",
        "distributions": distributions,
    }


def test_observed_profile_valid_and_per_distribution_isolation(tmp_path: Path) -> None:
    valid_profile = {
        "profiled_at": "2026-12-03T10:00:00Z",
        "row_count": 12500,
        "byte_size": 450000,
        "observed_temporal": {"start": "2024-01-01", "end": "2026-11-30"},
        "observed_bbox": [-69.64, -22.90, -57.45, -9.67],
        "gap_intervals": [["2025-02-01", "2025-02-05"]],
        "gaps_truncated": False,
        "checks": [
            {
                "rule_id": "fiscal-sum-balance",
                "rule_ref": "rules/fiscal-balance.md",
                "status": "warn",
                "severity": "warning",
                "affected_count": 3,
                "observed_num": 99.5,
                "expected_num": 100.0,
            }
        ],
    }
    bad_profile = {
        "profiled_at": "2026-12-03T10:00:00Z",
        "observed_bbox": [-68.0, -15.0, -67.0, -17.0],  # south > north
    }
    drift_doc = _make_drift_doc(
        [
            {"target_ref": "https://example.org/data/a.parquet", "status": "ok", "observed_profile": valid_profile},
            {"target_ref": "https://example.org/data/b.parquet", "status": "ok", "observed_profile": bad_profile},
        ]
    )
    _write_minimal_bundle(tmp_path, concept_body=_base_concept_md(), drift_doc=drift_doc)

    verifier = BundleVerifier(tmp_path, min_trust="discovery", allow_default_paths=False)
    plan = verifier.verify_concept("datasets/demo")
    assert plan.concept_report is not None
    rep = plan.concept_report

    assert rep.drift_status == "ok"
    assert rep.observed_attestation is not None
    dists = rep.observed_attestation["distributions"]
    # Sibling valid profile remains intact; invalid sibling is isolated to None.
    assert dists[0]["observed_profile"]["row_count"] == 12500
    assert dists[0]["observed_profile"]["checks"][0]["rule_ref"] == "rules/fiscal-balance.md"
    assert dists[1]["observed_profile"] is None
    assert any(
        d.code == "ODKN-W014" and d.subcode == "DRIFT_SCHEMA_INVALID" for d in rep.diagnostics
    )


def test_observed_profile_rejects_traversal_external_url_ipi_and_oversize(tmp_path: Path) -> None:
    traversal_profile = {
        "profiled_at": "2026-12-03T10:00:00Z",
        "checks": [{"rule_id": "bad-traversal", "rule_ref": "../secrets/rule.md", "status": "fail"}],
    }
    external_profile = {
        "profiled_at": "2026-12-03T10:00:00Z",
        "checks": [{"rule_id": "bad-external", "rule_ref": "https://evil.example/rule.md", "status": "fail"}],
    }
    ipi_profile = {
        "profiled_at": "2026-12-03T10:00:00Z",
        "checks": [{"rule_id": "bad-ipi", "rule_ref": "rules/norma\u200b.md", "status": "warn"}],
    }
    oversize_profile = {
        "profiled_at": "2026-12-03T10:00:00Z",
        "checks": [
            {"rule_id": f"r-{i:02d}-" + "x" * 50, "rule_ref": "rules/" + "a" * 240 + ".md", "status": "pass"}
            for i in range(60)
        ],
    }
    drift_doc = _make_drift_doc(
        [
            {"target_ref": "https://example.org/data/1.parquet", "status": "ok", "observed_profile": traversal_profile},
            {"target_ref": "https://example.org/data/2.parquet", "status": "ok", "observed_profile": external_profile},
            {"target_ref": "https://example.org/data/3.parquet", "status": "ok", "observed_profile": ipi_profile},
            {"target_ref": "https://example.org/data/4.parquet", "status": "ok", "observed_profile": oversize_profile},
        ]
    )
    _write_minimal_bundle(tmp_path, concept_body=_base_concept_md(), drift_doc=drift_doc)

    verifier = BundleVerifier(tmp_path, min_trust="discovery", allow_default_paths=False)
    plan = verifier.verify_concept("datasets/demo")
    assert plan.concept_report is not None
    rep = plan.concept_report
    assert rep.observed_attestation is not None
    assert all(d["observed_profile"] is None for d in rep.observed_attestation["distributions"])

    subcodes = [d.subcode for d in rep.diagnostics if d.code == "ODKN-W014"]
    assert subcodes.count("DRIFT_SCHEMA_INVALID") == 2
    assert "DRIFT_IPI_REJECTED" in subcodes
    assert "DRIFT_TOO_LARGE" in subcodes


def test_drift_heartbeat_valid_and_corrupt(tmp_path: Path) -> None:
    good_dir = tmp_path / "good"
    good_dir.mkdir()
    _write_minimal_bundle(
        good_dir,
        concept_body=_base_concept_md(),
        run_heartbeat={
            "run_at": "2026-12-03T11:30:00Z",
            "git_main_sha": "a" * 40,
            "concepts_checked": 1,
            "drifted_count": 0,
            "error_count": 0,
        },
    )
    srv = MCPServer(good_dir, min_trust="discovery", allow_default_paths=False)
    init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    odkn_caps = init_resp["result"]["capabilities"]["experimental"]["odkn"]
    assert odkn_caps["drift_heartbeat_at"] == "2026-12-03T11:30:00Z"
    assert odkn_caps["drift_git_main_sha"] == "a" * 40

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    _write_minimal_bundle(bad_dir, concept_body=_base_concept_md(), run_heartbeat="{not valid json")
    v_bad = BundleVerifier(bad_dir, min_trust="discovery", allow_default_paths=False)
    assert v_bad.drift_heartbeat_at is None
    assert any(
        f.code == "ODKN-W014" and f.subcode == "DRIFT_HEARTBEAT_INVALID" for f in v_bad.bundle_findings
    )


def test_mcp_get_concept_truncates_observed_profiles_over_32kib_only_on_copy(tmp_path: Path) -> None:
    # Build 4 distributions each with a ~12 KiB valid observed_profile (each < 16 KiB, total > 32 KiB).
    def _big_profile() -> dict[str, Any]:
        return {
            "profiled_at": "2026-12-03T10:00:00Z",
            "row_count": 100,
            "checks": [
                {"rule_id": f"chk-{i:02d}", "rule_ref": "rules/" + "r" * 200 + ".md", "status": "pass"}
                for i in range(42)
            ],
        }

    drift_doc = _make_drift_doc(
        [
            {"target_ref": f"https://example.org/data/{i}.parquet", "status": "ok", "observed_profile": _big_profile()}
            for i in range(4)
        ]
    )
    _write_minimal_bundle(tmp_path, concept_body=_base_concept_md(), drift_doc=drift_doc)

    srv = MCPServer(tmp_path, min_trust="discovery", allow_default_paths=False)

    # get_concept must truncate aggregate observed_profiles > 32 KiB on a copy.
    gc_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_concept", "arguments": {"concept_id": "datasets/demo"}},
        }
    )
    gc_obs = gc_resp["result"]["report"]["observed_attestation"]
    assert gc_obs.get("observed_profiles_truncated") is True
    assert any(d["observed_profile"] is None for d in gc_obs["distributions"])
    assert any(d["observed_profile"] is not None for d in gc_obs["distributions"])

    # get_trust_report must still return all 4 full observed_profiles intact (no mutation of cached report).
    tr_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "get_trust_report", "arguments": {"concept_id": "datasets/demo"}},
        }
    )
    tr_obs = tr_resp["result"]["observed_attestation"]
    assert "observed_profiles_truncated" not in tr_obs
    assert all(d["observed_profile"] is not None for d in tr_obs["distributions"])


# ---------------------------------------------------------------------------
# 3. Layer 2 v0.4: capabilities, data-service, schema_version 0.3 gating
# ---------------------------------------------------------------------------


def test_layer2_v04_capabilities_and_ckan_geoserver_data_service(tmp_path: Path) -> None:
    concept = (
        "---\n"
        "type: Dataset\n"
        "title: Servicio Geoespacial y CKAN\n"
        "description: Distribuciones con capabilities y data-service.\n"
        "resource: https://example.org/data/demo.parquet\n"
        'tags: ["TLP:CLEAR"]\n'
        "x-odkn:\n"
        "  distributions:\n"
        "    - ref: https://example.org/data/demo.parquet\n"
        "      media_type: application/vnd.apache.parquet\n"
        "    - ref: https://datos.example.org/api/3/action/datastore_search\n"
        "      media_type: application/json\n"
        "  contracts:\n"
        "    - standard: ogc-wfs/2.0\n"
        "      ref: https://geo.example.org/wfs\n"
        "---\n\n# Servicio Geoespacial y CKAN\n"
    )
    access_doc = {
        "schema_version": "0.4",
        "concept_id": "datasets/demo",
        "resources": [
            {
                "id": "parquet-range",
                "access_kind": "tabular-descriptor",
                "distribution_ref": "https://example.org/data/demo.parquet",
                "connector_id": "duckdb-httpfs",
                "capabilities": ["http-range-requests", "predicate-pushdown"],
                "max_bytes_hint": 10485760,
            },
            {
                "id": "ckan-ds",
                "access_kind": "data-service",
                "endpoint_uri": "https://datos.example.org/api/3/action/datastore_search",
                "conforms_to": "ckan-datastore:3.0",
                "resource_selector": "res-1234",
                "supported_formats": ["application/json", "text/csv"],
                "capabilities": ["pagination", "sql-filter"],
                "distribution_ref": "https://datos.example.org/api/3/action/datastore_search",
                "max_features_hint": 5000,
                "read_only": True,
                "connector_id": "ckan-datastore-client",
            },
            {
                "id": "geoserver-wfs",
                "access_kind": "data-service",
                "endpoint_uri": "https://geo.example.org/wfs",
                "conforms_to": "ogc-wfs:2.0",
                "resource_selector": "geonode:limites",
                "supported_formats": ["application/geo+json", "application/gml+xml"],
                "contract_ref": "https://geo.example.org/wfs",
                "max_features_hint": 2000,
                "read_only": True,
                "connector_id": "ogc-wfs-client",
            },
        ],
    }
    _write_minimal_bundle(tmp_path, concept_body=concept, access_doc=access_doc)
    findings = validate_bundle_dir(tmp_path)
    assert findings == []


def test_layer2_v03_rejects_capabilities_and_data_service(tmp_path: Path) -> None:
    access_doc = {
        "schema_version": "0.3",
        "concept_id": "datasets/demo",
        "resources": [
            {
                "id": "parquet-range",
                "access_kind": "tabular-descriptor",
                "distribution_ref": "https://example.org/data/a.parquet",
                "connector_id": "duckdb-httpfs",
                "capabilities": ["http-range-requests"],
                "max_bytes_hint": 1024,
            }
        ],
    }
    _write_minimal_bundle(tmp_path, concept_body=_base_concept_md(), access_doc=access_doc)
    findings = validate_bundle_dir(tmp_path)
    assert any(f.code == "ODKN-E010" and f.subcode == "ACCESS_SCHEMA_INVALID" for f in findings)


def test_data_service_bad_refs_and_writable_policy_and_discovery_block(tmp_path: Path) -> None:
    access_doc = {
        "schema_version": "0.4",
        "concept_id": "datasets/demo",
        "resources": [
            {
                "id": "writable-wfs",
                "access_kind": "data-service",
                "endpoint_uri": "https://geo.example.org/wfs",
                "conforms_to": "ogc-wfs:2.0",
                "resource_selector": "demo:layer",
                "supported_formats": ["application/geo+json"],
                "distribution_ref": "https://example.org/data/missing.parquet",
                "contract_ref": "https://example.org/contracts/missing.json",
                "max_features_hint": 500,
                "read_only": False,
                "connector_id": "ogc-wfs-client",
            }
        ],
    }
    _write_minimal_bundle(tmp_path, concept_body=_base_concept_md(), access_doc=access_doc)

    findings = validate_bundle_dir(tmp_path)
    codes = [(f.code, f.subcode) for f in findings]
    assert codes.count(("ODKN-E003", "ACCESS_REF_INVALID")) == 2
    assert ("ODKN-W012", "PROTECTED_ACCESS_NO_POLICY") in codes

    # Discovery profile must block read_only: false data-service in BundleVerifier.
    v_disc = BundleVerifier(tmp_path, min_trust="discovery", allow_default_paths=False)
    plan_disc = v_disc.verify_concept("datasets/demo")
    assert plan_disc.ok is False
    assert "writable data-service blocked in discovery mode" in (plan_disc.error or "")

    # Production profile requires human/institutional attestation for read_only: false.
    v_prod = BundleVerifier(tmp_path, min_trust="production", allow_default_paths=False)
    plan_prod = v_prod.verify_concept("datasets/demo")
    assert plan_prod.ok is False


def test_v03_core_bundle_regression() -> None:
    core_valid = ODKN_ROOT / "conformance" / "cases" / "core-valid"
    findings = validate_bundle_dir(core_valid, ValidationOptions(min_trust="discovery"))
    assert findings == []


# ---------------------------------------------------------------------------
# 4. DDD Glossary OKF v0.3 Parsing & Domain Enum Parity
# ---------------------------------------------------------------------------


def test_glossary_okf_frontmatter_and_domain_enums() -> None:
    glossary_path = ODKN_ROOT / "GLOSSARY.md"
    raw = glossary_path.read_bytes()
    doc = parse_document(raw)
    assert doc.frontmatter.get("type") == "Reference"

    text = raw.decode("utf-8")
    # Domain enums & normative terms that must remain synchronized with schemas.
    for token in (
        "tabular-descriptor",
        "server-sql",
        "api-stream",
        "cli-sandbox",
        "data-service",
        "observed_attestation",
        "TLP:CLEAR",
        "TLP:RED",
        "custodian",
        "curator",
        "observer",
        "rule_ref",
    ):
        assert token in text, f"Expected domain token {token!r} in usecases/odkn/GLOSSARY.md"
