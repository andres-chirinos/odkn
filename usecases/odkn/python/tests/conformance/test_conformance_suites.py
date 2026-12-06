"""Normative ODKN conformance suite runner (`suite.json`, `verify-suite.json`, and sample bundles)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from odkn import (
    BundleFS,
    BundleVerifier,
    ValidationOptions,
    VerifyOptions,
    load_node_trust_config,
    sort_findings,
    validate_bundle_dir,
    verify_bundle_fs,
)


def _locate_spec_root() -> Path:
    cur = Path(__file__).resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "conformance" / "suite.json").is_file() and (
            candidate / "schema" / "odkn-verify-result.schema.json"
        ).is_file():
            return candidate
    raise RuntimeError("Could not locate usecases/odkn spec root")


_SPEC_ROOT = _locate_spec_root()
_CONFORMANCE_DIR = _SPEC_ROOT / "conformance"
_SUITE = json.loads((_CONFORMANCE_DIR / "suite.json").read_text(encoding="utf-8"))
_VERIFY_SUITE = json.loads((_CONFORMANCE_DIR / "verify-suite.json").read_text(encoding="utf-8"))
_VERIFY_RESULT_SCHEMA = Draft202012Validator(
    json.loads((_SPEC_ROOT / "schema" / "odkn-verify-result.schema.json").read_text(encoding="utf-8")),
    format_checker=FormatChecker(),
)


@pytest.mark.parametrize("tc", _SUITE["cases"], ids=lambda c: f"{c['suite_tier']}/{c['id']}")
def test_conformance_suite(tc: dict[str, Any], conformance_dir: Path) -> None:
    bundle_dir = conformance_dir / tc["bundle_path"]
    eval_ts = tc["evaluation_time"].replace("Z", "+00:00")
    eval_time = datetime.fromisoformat(eval_ts).astimezone(UTC)

    findings = validate_bundle_dir(
        bundle_dir,
        ValidationOptions(min_trust=tc["min_trust"]),
    )

    if tc.get("verify_crypto"):
        cfg_path = conformance_dir / tc["trust_config_path"] if tc.get("trust_config_path") else ""
        cfg = (
            load_node_trust_config(str(cfg_path), allow_default_paths=False)
            if cfg_path
            else load_node_trust_config("", allow_default_paths=False)
        )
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
    got = [(f.path, f.code, f.subcode, str(f.severity)) for f in findings]
    want = [(e["path"], e["code"], e["subcode"], e["severity"]) for e in tc["expected_findings"]]
    assert got == want


@pytest.mark.parametrize("tc", _VERIFY_SUITE["cases"], ids=lambda c: c["id"])
def test_verify_conformance_suite(tc: dict[str, Any], conformance_dir: Path) -> None:
    bundle_dir = conformance_dir / tc["bundle_path"]
    trust_path = conformance_dir / tc["trust_config_path"]
    eval_time = datetime.fromisoformat(tc["evaluation_time"].replace("Z", "+00:00")).astimezone(UTC)

    cfg = load_node_trust_config(trust_path, allow_default_paths=tc["allow_default_paths"])
    verifier = BundleVerifier(
        bundle_dir,
        min_trust=tc["min_trust"],
        node_config=cfg,
        now=eval_time,
        allow_default_paths=tc["allow_default_paths"],
    )
    res = verifier.verify_concept(tc["concept_id"])
    res_dict = res.to_dict()
    assert list(_VERIFY_RESULT_SCHEMA.iter_errors(res_dict)) == []

    exp = tc["expected"]
    assert res.ok is exp["ok"]
    if "snapshot_valid_end" in exp:
        assert res.snapshot_valid_end == exp["snapshot_valid_end"]
    if "drift_status" in exp:
        assert res.concept_report is not None
        assert res.concept_report.drift_status == exp["drift_status"]
    for sub in exp.get("bundle_subcodes", []):
        assert any(f.subcode == sub for f in res.bundle_findings)
    for sub in exp.get("concept_subcodes", []):
        assert res.concept_report is not None
        assert any(d.subcode == sub for d in res.concept_report.diagnostics)
    for layer in exp.get("degraded_layers", []):
        assert layer in res.degraded_layers


def test_lapaz_sample_bundle_valid(samples_dir: Path) -> None:
    sample_dir = samples_dir / "lapaz_movilidad"
    assert sample_dir.is_dir()
    findings = validate_bundle_dir(sample_dir)
    errors = [f for f in findings if f.severity == "error"]
    assert errors == []


def test_presupuesto_longitudinal_sample_bundle_valid(samples_dir: Path) -> None:
    sample_dir = samples_dir / "presupuesto_longitudinal"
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
