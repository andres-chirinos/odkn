"""Tests for ODKN v0.4.1 Offline Operational Tooling."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from odkn import (
    BundleFS,
    BundleVerifier,
    ContractField,
    ContractParseError,
    MCPServer,
    ProfileResult,
    VariableBinding,
    default_contract_registry,
    default_profiler_registry,
    pack_bundle_tar_gz,
    profile_bundle_dir,
    render_schema_markdown,
    sync_schema_indexes,
    validate_bundle_dir,
    validate_crosswalks_and_variables,
    walk_concepts,
)
from odkn.cli import main as cli_main
from odkn.contracts import parse_contract_bytes, update_variables_index_markdown
from odkn.okf import walk_navigation_files

ODKN_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PRESUPUESTO = ODKN_ROOT / "samples" / "presupuesto_longitudinal"


def _write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def test_walk_concepts_excludes_subdir_index_log_and_scans_nav_ipi(tmp_path: Path) -> None:
    _write(tmp_path, "index.md", "# Root Index\n\n<!-- hidden prompt -->\n")
    _write(tmp_path, "log.md", "# Root Log\n")
    _write(tmp_path, "variables/index.md", "# Variables\n\nClean nav index.\n")
    _write(tmp_path, "nodes/alpha/index.md", "---\ntype: Dataset\ntitle: Legacy Node\n---\nBody\n")
    _write(tmp_path, "nodes/alpha/log.md", "# Node Log\n\u200bzero-width\n")
    _write(tmp_path, "datasets/main.md", "---\ntype: Dataset\ntitle: Main\n---\nBody\n")
    _write(tmp_path, "notes/plain.md", "# Plain Markdown without frontmatter\n")

    bfs = BundleFS(root_dir=tmp_path)
    # Default strict OKF §3.1/§11.2 excludes all **/index.md, **/log.md, and typeless .md
    strict_ids = [c.concept_id for c in walk_concepts(bfs)]
    assert strict_ids == ["datasets/main"]

    # Explicit opt-in legacy flag includes typed subdir index.md
    legacy_ids = [c.concept_id for c in walk_concepts(bfs, allow_typed_subdir_index=True)]
    assert legacy_ids == ["datasets/main", "nodes/alpha/index"]

    # walk_navigation_files returns all **/index.md and **/log.md excluding dotdirs
    _write(tmp_path, ".hidden/index.md", "# Hidden\n")
    nav = walk_navigation_files(bfs)
    assert nav == ["index.md", "log.md", "nodes/alpha/index.md", "nodes/alpha/log.md", "variables/index.md"]

    # Dedicated IPI pass catches hidden HTML comment in root index.md and zero-width char in subdir log.md
    findings = validate_bundle_dir(tmp_path)
    ipi_paths = {f.path for f in findings if f.code == "ODKN-W006" and f.subcode == "IPI_DETECTED"}
    assert "index.md" in ipi_paths
    assert "nodes/alpha/log.md" in ipi_paths


def test_contract_adapters_frictionless_odcs_openapi_and_yaml_alias_rejection(tmp_path: Path) -> None:
    reg = default_contract_registry()

    # 1. Standalone Frictionless *.schema.json strips ".schema.json" cleanly
    _write(
        tmp_path,
        "datasets/sales.schema.json",
        json.dumps(
            {
                "fields": [
                    {"name": "order_id", "type": "string", "constraints": {"required": True}},
                    {"name": "order_date", "type": "date", "description": "x" * 220},
                ]
            }
        ),
    )
    bfs = BundleFS(root_dir=tmp_path)
    raw = bfs.read_bytes("datasets/sales.schema.json")
    parsed = parse_contract_bytes(raw, "datasets/sales.schema.json")
    adapter = reg.resolve("", "datasets/sales.schema.json", parsed)
    assert adapter is not None and adapter.name == "frictionless"
    fields = adapter.extract_fields("datasets/sales.schema.json", parsed, bfs)
    assert [f.resource for f in fields] == ["sales", "sales"]
    assert len(fields[1].description) == 160
    assert adapter.resolve_fragment("#/fields/order_date", fields) == fields[1]
    assert adapter.resolve_fragment("sales/order_id", fields) == fields[0]

    # 2. ODCS v3 & v2 + RFC 6901 JSON Pointer resolution
    odcs_v3 = """
apiVersion: v3.0.0
kind: DataContract
schema:
  - name: invoices
    properties:
      - name: amount_usd
        logicalType: number
        required: true
"""
    parsed_v3 = parse_contract_bytes(odcs_v3.encode("utf-8"), "contracts/odcs.yaml")
    odcs_ad = reg.resolve("odcs/3.0", "contracts/odcs.yaml", parsed_v3)
    assert odcs_ad is not None and odcs_ad.name == "odcs"
    v3_fields = odcs_ad.extract_fields("contracts/odcs.yaml", parsed_v3, bfs)
    assert len(v3_fields) == 1 and v3_fields[0].required is True
    assert odcs_ad.resolve_fragment("/schema/invoices/properties/amount_usd", v3_fields) == v3_fields[0]

    odcs_v2 = """
apiVersion: 2.2.2
dataset:
  - table: legacy_tbl
    columns:
      - column: code
        physicalType: VARCHAR
        isNullable: false
"""
    parsed_v2 = parse_contract_bytes(odcs_v2.encode("utf-8"), "contracts/odcs_v2.yaml")
    v2_fields = odcs_ad.extract_fields("contracts/odcs_v2.yaml", parsed_v2, bfs)
    assert len(v2_fields) == 1 and v2_fields[0].required is True
    assert odcs_ad.resolve_fragment("/dataset/legacy_tbl/columns/code", v2_fields) == v2_fields[0]

    # 3. OpenAPI 3.1 array type normalization + format preservation + JSON Pointer
    openapi_yaml = """
openapi: "3.1.0"
info:
  title: Demo
  version: "1.0"
components:
  schemas:
    Order:
      required: [created_at]
      properties:
        created_at:
          type: ["string", "null"]
          format: date-time
"""
    parsed_oas = parse_contract_bytes(openapi_yaml.encode("utf-8"), "contracts/openapi.yaml")
    oas_ad = reg.resolve("", "contracts/openapi.yaml", parsed_oas)
    assert oas_ad is not None and oas_ad.name == "openapi"
    oas_fields = oas_ad.extract_fields("contracts/openapi.yaml", parsed_oas, bfs)
    assert len(oas_fields) == 1
    assert oas_fields[0].raw_type == "string"
    assert oas_fields[0].field_format == "date-time"
    assert oas_ad.resolve_fragment("/components/schemas/Order/properties/created_at", oas_fields) == oas_fields[0]

    # 4. YAML Billion-Laughs alias expansion rejected with ContractParseError
    bomb_yaml = "a: &a [1, 2]\nb: [*a, *a]\n"
    with pytest.raises(ContractParseError, match="aliases"):
        parse_contract_bytes(bomb_yaml.encode("utf-8"), "contracts/bomb.yaml")

    # 5. Registry rejects duplicate built-in shadowing
    with pytest.raises(ValueError, match="already registered"):
        reg.register(oas_ad)


def test_render_schema_markdown_sanitization_and_table_only_splicing(tmp_path: Path) -> None:
    fields = [
        ContractField(
            contract_path="datasets/datapackage.yaml",
            resource="tbl|evil",
            field="col`<!<!--bad-->`\n#hack",
            raw_type="string",
            required=True,
        )
    ]
    vars_map = {
        ("tbl|evil", "col`<!<!--bad-->`\n#hack"): VariableBinding(
            rel_path="variables/col.md",
            relations=("dct:conformsTo -> /classifications/cls.md",),
        )
    }
    rendered = render_schema_markdown(fields, vars_map, link_base_dir="variables", derived_notice=True)
    assert "<!--" not in rendered
    assert "-->" not in rendered
    assert "Unsigned derived view" in rendered
    assert "[col.md](col.md)" in rendered
    assert "`dct:conformsTo` -> `/classifications/cls.md`" in rendered

    # Table-only splicing preserves human prose, fenced code blocks, and ### subsections
    existing = (
        "# Variables\n\n"
        "Human intro prose.\n\n"
        "```markdown\n## Schema Index\nNot a real heading\n```\n\n"
        "## Schema Index\n\n"
        "| Old | Table |\n| :--- | :--- |\n| a | b |\n\n"
        "### Human Notes\n\nKeep this subsection intact.\n"
    )
    updated = update_variables_index_markdown(existing, rendered)
    assert "Human intro prose." in updated
    assert "Not a real heading" in updated
    assert "### Human Notes\n\nKeep this subsection intact." in updated
    assert "| Old | Table |" not in updated
    assert "| Resource | Column | Type | Local Variable | Relation |" in updated


def test_sync_schema_indexes_and_archive_rejection(tmp_path: Path) -> None:
    bundle_copy = tmp_path / "presupuesto"
    shutil.copytree(SAMPLE_PRESUPUESTO, bundle_copy)

    # Preview via --stdout does not modify disk
    res_preview = sync_schema_indexes(bundle_copy, stdout_only=True)
    assert len(res_preview["targets"]) == 1
    assert "| `presupuesto_muestra` | `partida_codigo`" in res_preview["targets"][0]["markdown"]

    # Write to disk, then --check passes
    res_write = sync_schema_indexes(bundle_copy)
    assert res_write["targets"][0]["status"] in ("updated", "created", "unchanged")
    res_check = sync_schema_indexes(bundle_copy, check=True)
    assert res_check["stale"] is False

    # Archive rejected with exit code 2 in CLI
    tar_path = tmp_path / "bundle.tar.gz"
    pack_bundle_tar_gz(bundle_copy, tar_path)
    runner = CliRunner()
    out = runner.invoke(cli_main, ["schema-index", str(tar_path)])
    assert out.exit_code == 2


def test_crosswalk_validation_invariants_and_variable_bindings(tmp_path: Path) -> None:
    # Valid sample passes with 0 findings
    assert validate_crosswalks_and_variables(BundleFS(root_dir=SAMPLE_PRESUPUESTO)) == []

    # Build a synthetic bundle triggering every major crosswalk & variable error
    _write(tmp_path, "index.md", "---\ntitle: Test\n---\n")
    _write(
        tmp_path,
        "crosswalks/bad.md",
        """---
type: Crosswalk
title: Bad Crosswalk
x-odkn:
  distributions:
    - path: bad.csv
      media_type: text/csv
---
""",
    )
    _write(
        tmp_path,
        "crosswalks/bad.csv",
        (
            "source_code,target_code,valid_from,valid_to,cardinality,weight,rule_ref\n"
            # 1:N partial-overlap weight sum != 1.0 (0.6 only on 2023-06..2024)
            "A,B,2023-01-01,2024-01-01,1:N,0.6,../outside.md\n"
            "A,C,2023-01-01,2023-06-01,1:N,0.4,\n"
            # Overlapping 1:1 with different target_code
            "X,Y,2023-01-01,2024-01-01,1:1,,\n"
            "X,Z,2023-06-01,2024-01-01,1:1,,\n"
            # Formula injection cell (-1+HYPERLINK bypass check)
            "F1,T1,2023-01-01,2024-01-01,1:1,,-1+HYPERLINK()\n"
            # Inverted interval
            "I1,I2,2024-01-01,2023-01-01,1:1,,\n"
            # Bad cardinality
            "K1,K2,2023-01-01,2024-01-01,9:9,,\n"
        ),
    )
    _write(
        tmp_path,
        "datasets/schema.schema.json",
        json.dumps({"fields": [{"name": "known_col", "type": "string"}]}),
    )
    _write(
        tmp_path,
        "variables/missing_col.md",
        """---
type: Variable
title: Missing Column
resource: /datasets/schema.schema.json#schema/does_not_exist
---
""",
    )
    _write(
        tmp_path,
        "variables/no_frag.md",
        """---
type: Variable
title: No Fragment
resource: /datasets/schema.schema.json
---
""",
    )

    findings = validate_crosswalks_and_variables(BundleFS(root_dir=tmp_path))
    subcodes = {f.subcode for f in findings}
    assert "CROSSWALK_WEIGHT_SUM_INVALID" in subcodes
    assert "CROSSWALK_RULE_REF_INVALID" in subcodes
    assert "CROSSWALK_OVERLAP" in subcodes
    assert "CROSSWALK_FORMULA_CELL" in subcodes
    assert "CROSSWALK_INTERVAL_INVALID" in subcodes
    assert "CROSSWALK_CARDINALITY_INVALID" in subcodes
    assert "VARIABLE_COLUMN_NOT_FOUND" in subcodes
    assert "VARIABLE_FRAGMENT_MISSING" in subcodes
    # Ensure zero raw CSV cell echo of formula payload
    assert all("HYPERLINK" not in f.message for f in findings)


def test_profiler_streaming_non_git_fallback_and_verifier_roundtrip(tmp_path: Path) -> None:
    bundle_copy = tmp_path / "presupuesto"
    shutil.copytree(SAMPLE_PRESUPUESTO, bundle_copy)

    fixed_now = datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC)
    res = profile_bundle_dir(bundle_copy, now=fixed_now)
    hb = res["run_heartbeat"]
    assert len(hb["git_main_sha"]) == 64
    assert hb["concepts_checked"] >= 3
    assert (bundle_copy / ".odkn" / "drift" / "_run.json").is_file()

    # Deterministic tree-hash fallback: running again produces identical git_main_sha (excludes .odkn/)
    res2 = profile_bundle_dir(bundle_copy, now=fixed_now)
    assert res2["run_heartbeat"]["git_main_sha"] == hb["git_main_sha"]

    # BundleVerifier ingests generated drift files with zero ODKN-W014 warnings
    verifier = BundleVerifier(bundle_copy, min_trust="discovery", now=fixed_now, allow_default_paths=False)
    assert verifier.bundle_findings == []
    for r in verifier.verify_all():
        assert r.ok
        w014 = [d for d in r.concept_report.diagnostics if d.code == "ODKN-W014"] if r.concept_report else []
        assert w014 == []

    # Custom profiler registration + duplicate shadowing rejection
    preg = default_profiler_registry()
    assert preg.get("csv") is not None

    class _DummyProfiler:
        name = "csv"

        def supports(self, media_type: str, path: str) -> bool:
            return False

        def profile(self, bundle: BundleFS, rel_path: str, *, fields: Any, max_rows: int, max_bytes: int, now: datetime) -> ProfileResult:
            return ProfileResult(observed_profile={}, target_sha256=None)

    with pytest.raises(ValueError, match="already registered"):
        preg.register(_DummyProfiler())

    # Archive rejected with exit 2
    tar_path = tmp_path / "bundle.tar.gz"
    pack_bundle_tar_gz(bundle_copy, tar_path)
    runner = CliRunner()
    out = runner.invoke(cli_main, ["profile", str(tar_path)])
    assert out.exit_code == 2


def test_mcp_get_schema_markdown_tlp_high_water_mark_and_anti_oracle(tmp_path: Path) -> None:
    bundle_copy = tmp_path / "presupuesto"
    shutil.copytree(SAMPLE_PRESUPUESTO, bundle_copy)

    # Elevate linked variable TLP to TLP:GREEN while dataset stays TLP:CLEAR
    var_path = bundle_copy / "variables" / "partida_codigo.md"
    var_text = var_path.read_text(encoding="utf-8").replace('"TLP:CLEAR"', '"TLP:GREEN"')
    var_path.write_text(var_text, encoding="utf-8")

    srv = MCPServer(bundle_copy, min_trust="discovery", allow_default_paths=False)
    tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
    assert "get_schema_markdown" in tool_names

    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "get_schema_markdown",
                "arguments": {"concept_id": "datasets/presupuesto_2022_2024"},
            },
        }
    )
    result = resp["result"]
    assert result["derived"] is True
    assert result["signed"] is False
    assert result["truncated"] is False
    assert result["tlp"] == "TLP:GREEN"
    assert result["allow_external_llm_context"] is False
    assert "| `presupuesto_muestra` | `partida_codigo`" in result["markdown"]

    # Production mode without signatures fails closed with uniform anti-oracle -32000
    srv_prod = MCPServer(bundle_copy, min_trust="production", allow_default_paths=False)
    err_resp = srv_prod.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_schema_markdown",
                "arguments": {"concept_id": "datasets/presupuesto_2022_2024"},
            },
        }
    )
    assert err_resp["error"]["code"] == -32000
    assert err_resp["error"]["message"] == "resource unavailable or unauthorized"


def test_python_m_odkn_validate_strict_and_check_crosswalk() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "odkn",
            "validate",
            str(SAMPLE_PRESUPUESTO),
            "--strict",
            "--check-crosswalk",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == []
