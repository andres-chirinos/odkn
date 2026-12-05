"""Golden conformance suite runner for ODKN v0.3 (usecases/odkn/conformance/suite.json)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from odkn import (
    BundleFS,
    BundleVerifier,
    ValidationOptions,
    VerifyOptions,
    load_node_trust_config,
    parse_document,
    sort_findings,
    validate_bundle_dir,
    verify_bundle_fs,
)

ODKN_ROOT = Path(__file__).resolve().parents[2]
CONFORMANCE_DIR = ODKN_ROOT / "conformance"
SUITE = json.loads((CONFORMANCE_DIR / "suite.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("tc", SUITE["cases"], ids=lambda c: f"{c['suite_tier']}/{c['id']}")
def test_conformance_suite(tc: dict) -> None:
    bundle_dir = CONFORMANCE_DIR / tc["bundle_path"]
    eval_ts = tc["evaluation_time"].replace("Z", "+00:00")
    eval_time = datetime.fromisoformat(eval_ts).astimezone(UTC)

    findings = validate_bundle_dir(
        bundle_dir,
        ValidationOptions(min_trust=tc["min_trust"]),
    )

    if tc.get("verify_crypto"):
        cfg_path = CONFORMANCE_DIR / tc["trust_config_path"] if tc.get("trust_config_path") else ""
        cfg = load_node_trust_config(str(cfg_path)) if cfg_path else load_node_trust_config()
        vres = verify_bundle_fs(
            BundleFS(root_dir=bundle_dir),
            VerifyOptions(node_config=cfg, min_trust=tc["min_trust"], now=eval_time),
        )
        findings.extend(vres.bundle_findings)
        for rep in vres.reports.values():
            findings.extend(rep.diagnostics)
        for rep in vres.access_reports.values():
            findings.extend(rep.diagnostics)
        for rep in vres.policy_reports.values():
            findings.extend(rep.diagnostics)

    sort_findings(findings)
    got = [(f.path, f.code, f.subcode, f.severity) for f in findings]
    want = [(e["path"], e["code"], e["subcode"], e["severity"]) for e in tc["expected_findings"]]
    assert got == want


def test_lapaz_sample_bundle_valid() -> None:
    sample_dir = ODKN_ROOT / "samples" / "lapaz_movilidad"
    assert sample_dir.is_dir()
    findings = validate_bundle_dir(sample_dir)
    errors = [f for f in findings if f.severity == "error"]
    assert errors == []


def test_presupuesto_longitudinal_sample_bundle_valid() -> None:
    sample_dir = ODKN_ROOT / "samples" / "presupuesto_longitudinal"
    assert sample_dir.is_dir()
    findings = validate_bundle_dir(sample_dir, ValidationOptions(check_crosswalk=True))
    assert findings == []

    verifier = BundleVerifier(sample_dir, min_trust="discovery", allow_default_paths=False)
    assert verifier.bundle_findings == []
    results = verifier.verify_all()
    assert len(results) == 6
    assert all(r.ok for r in results)
    concept_ids = {r.concept_id for r in results}
    expected = {
        "datasets/presupuesto_2022_2024",
        "classifications/clasificador_presupuestario",
        "crosswalks/partidas_2022_2023",
        "variables/partida_codigo",
        "computations/harmonizar_partidas",
        "rules/resolucion_split_25200",
    }
    assert concept_ids == expected


def test_methodology_okf_frontmatter() -> None:
    doc = parse_document((ODKN_ROOT / "METHODOLOGY.md").read_bytes())
    assert doc.frontmatter.get("type") == "Reference"
