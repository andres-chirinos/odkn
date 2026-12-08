"""Integration tests for BundleFS, archives, atomic writers, CSV profiler, git probe, and contract adapters."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from odkn.adapters.contract_adapters import default_contract_registry
from odkn.adapters.csv_profiler import CSVDistributionProfiler, default_profiler_registry
from odkn.adapters.fs_bundle import (
    AtomicFileSystemWriter,
    BundleFS,
    open_bundle,
    write_host_file_atomic,
)
from odkn.adapters.git_probe import GitSubprocessRevisionProbe, resolve_git_main_sha
from odkn.adapters.yaml_parser import parse_contract_bytes
from odkn.domain.models import ContractField, ContractParseError


def test_bundle_fs_and_atomic_writer_reject_symlinks_and_escape(tmp_path: Path) -> None:
    bdir = tmp_path / "bundle"
    bdir.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")
    (bdir / "ok.txt").write_text("hello", encoding="utf-8")
    (bdir / "escape.txt").symlink_to(outside)

    sub_link = bdir / "linked_dir"
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    (out_dir / "nested.txt").write_text("nested", encoding="utf-8")
    sub_link.symlink_to(out_dir)

    bfs = BundleFS(root_dir=bdir)
    assert bfs.list_files() == ["ok.txt"]
    with pytest.raises(FileNotFoundError):
        bfs.read_bytes("escape.txt")
    with pytest.raises(FileNotFoundError):
        bfs.read_bytes("linked_dir/nested.txt")
    with pytest.raises(FileNotFoundError, match="escapes"):
        bfs.read_bytes("../secret.txt")

    writer = AtomicFileSystemWriter(bdir)
    writer.write_text_atomic("sub/clean.txt", "atomic-ok\n")
    assert (bdir / "sub" / "clean.txt").read_text(encoding="utf-8") == "atomic-ok\n"
    writer.write_bytes_atomic("sub/raw.bin", b"\x00\x01")
    assert (bdir / "sub" / "raw.bin").read_bytes() == b"\x00\x01"

    with pytest.raises(ValueError, match="symlink"):
        writer.write_text_atomic("escape.txt", "overwrite")
    with pytest.raises(ValueError, match="symlink"):
        writer.write_text_atomic("linked_dir/new.txt", "overwrite")

    host_target = tmp_path / "cfg" / "trust_providers.yaml"
    write_host_file_atomic(host_target, "providers: {}\n", mode=0o600)
    if os.name == "posix":
        assert stat.S_IMODE(host_target.stat().st_mode) == 0o600


def test_open_bundle_zip_bomb_limits_and_unsupported_format(tmp_path: Path) -> None:
    zp = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"A" * 100_000)

    with pytest.raises(ValueError, match="max decompressed size"):
        open_bundle(zp, max_total_bytes=1024)

    zp2 = tmp_path / "many.zip"
    with zipfile.ZipFile(zp2, "w") as zf:
        for i in range(10):
            zf.writestr(f"f{i}.txt", b"x")
    with pytest.raises(ValueError, match="max_files"):
        open_bundle(zp2, max_files=5)

    bad_fmt = tmp_path / "archive.rar"
    bad_fmt.write_bytes(b"rar")
    with pytest.raises(ValueError, match="unsupported bundle format"):
        open_bundle(bad_fmt)
    with pytest.raises(FileNotFoundError):
        open_bundle(tmp_path / "nonexistent_bundle")


def test_contract_adapters_frictionless_odcs_openapi_and_yaml_limits(tmp_path: Path) -> None:
    reg = default_contract_registry()

    sales_path = tmp_path / "datasets" / "sales.schema.json"
    sales_path.parent.mkdir(parents=True, exist_ok=True)
    sales_path.write_text(
        json.dumps(
            {
                "fields": [
                    {"name": "order_id", "type": "string", "constraints": {"required": True}},
                    {"name": "order_date", "type": "date", "description": "x" * 220},
                ]
            }
        ),
        encoding="utf-8",
    )

    # Also test Frictionless datapackage with external schema ref and remote ref warning
    dp_doc = {
        "resources": [
            {"name": "sales_ext", "schema": "sales.schema.json"},
            {"name": "remote_res", "schema": "https://example.org/remote.json"},
            {"name": "missing_res", "schema": "missing.schema.json"},
        ]
    }
    bfs = BundleFS(root_dir=tmp_path)
    diags = []
    fl_ad = reg.resolve("datapackage/2.0", "datasets/datapackage.json", dp_doc)
    assert fl_ad is not None and fl_ad.name == "frictionless"
    dp_fields = fl_ad.extract_fields("datasets/datapackage.json", dp_doc, bfs, diagnostics=diags)
    assert len(dp_fields) == 2
    assert {d.subcode for d in diags} == {"CONTRACT_REMOTE_REF_SKIPPED", "CONTRACT_SCHEMA_REF_MISSING"}

    raw = bfs.read_bytes("datasets/sales.schema.json")
    parsed = parse_contract_bytes(raw, "datasets/sales.schema.json")
    adapter = reg.resolve("", "datasets/sales.schema.json", parsed)
    assert adapter is not None and adapter.name == "frictionless"
    fields = adapter.extract_fields("datasets/sales.schema.json", parsed, bfs)
    assert [f.resource for f in fields] == ["sales", "sales"]
    assert len(fields[1].description) == 160
    assert adapter.resolve_fragment("#/fields/order_date", fields) == fields[1]
    assert adapter.resolve_fragment("sales/order_id", fields) == fields[0]

    # ODCS v3 & v2
    odcs_v3 = (
        "apiVersion: v3.0.0\nkind: DataContract\nschema:\n"
        "  - name: invoices\n    properties:\n      - name: amount_usd\n        logicalType: number\n        required: true\n"
    )
    parsed_v3 = parse_contract_bytes(odcs_v3.encode("utf-8"), "contracts/odcs.yaml")
    odcs_ad = reg.resolve("odcs/3.0", "contracts/odcs.yaml", parsed_v3)
    assert odcs_ad is not None and odcs_ad.name == "odcs"
    v3_fields = odcs_ad.extract_fields("contracts/odcs.yaml", parsed_v3, bfs)
    assert len(v3_fields) == 1 and v3_fields[0].required is True
    assert odcs_ad.resolve_fragment("/schema/invoices/properties/amount_usd", v3_fields) == v3_fields[0]

    odcs_v2 = (
        "apiVersion: 2.2.2\ndataset:\n  - table: legacy_tbl\n    columns:\n"
        "      - column: code\n        physicalType: VARCHAR\n        isNullable: false\n"
    )
    parsed_v2 = parse_contract_bytes(odcs_v2.encode("utf-8"), "contracts/odcs_v2.yaml")
    v2_fields = odcs_ad.extract_fields("contracts/odcs_v2.yaml", parsed_v2, bfs)
    assert len(v2_fields) == 1 and v2_fields[0].required is True
    assert odcs_ad.resolve_fragment("/dataset/legacy_tbl/columns/code", v2_fields) == v2_fields[0]

    # OpenAPI 3.1
    openapi_yaml = (
        'openapi: "3.1.0"\ninfo:\n  title: Demo\n  version: "1.0"\ncomponents:\n  schemas:\n'
        "    Order:\n      required: [created_at]\n      properties:\n"
        '        created_at:\n          type: ["string", "null"]\n          format: date-time\n'
        '        ext_prop:\n          $ref: "https://example.org/ext.json"\n'
    )
    parsed_oas = parse_contract_bytes(openapi_yaml.encode("utf-8"), "contracts/openapi.yaml")
    oas_ad = reg.resolve("", "contracts/openapi.yaml", parsed_oas)
    assert oas_ad is not None and oas_ad.name == "openapi"
    oas_diags = []
    oas_fields = oas_ad.extract_fields("contracts/openapi.yaml", parsed_oas, bfs, diagnostics=oas_diags)
    assert len(oas_fields) == 1
    assert oas_fields[0].raw_type == "string" and oas_fields[0].field_format == "date-time"
    assert oas_ad.resolve_fragment("/components/schemas/Order/properties/created_at", oas_fields) == oas_fields[0]
    assert oas_ad.resolve_fragment("Order/created_at", oas_fields) == oas_fields[0]
    assert oas_ad.resolve_fragment("", oas_fields) is None
    assert odcs_ad.resolve_fragment("invoices/amount_usd", v3_fields) == v3_fields[0]
    assert odcs_ad.resolve_fragment("", v3_fields) is None
    assert adapter.resolve_fragment("order_id", fields) == fields[0]
    assert adapter.resolve_fragment("", fields) is None
    assert any(d.subcode == "CONTRACT_REMOTE_REF_SKIPPED" for d in oas_diags)

    # YAML alias & deep-nesting DoS rejection + invalid JSON/UTF-8 + inline Frictionless + ODCS temporal formats
    with pytest.raises(ContractParseError, match="aliases"):
        parse_contract_bytes(b"a: &a [1, 2]\nb: [*a, *a]\n", "contracts/bomb.yaml")
    deep_yaml = ("[" * 40 + "1" + "]" * 40).encode("utf-8")
    with pytest.raises(ContractParseError, match="depth"):
        parse_contract_bytes(deep_yaml, "contracts/deep.yaml")
    with pytest.raises(ContractParseError):
        parse_contract_bytes(b"{invalid json", "contracts/bad.json")
    with pytest.raises(ContractParseError):
        parse_contract_bytes(b"\xff\xfe", "contracts/bad_utf8.yaml")
    with pytest.raises(ValueError, match="already registered"):
        reg.register(oas_ad)

    inline_dp = parse_contract_bytes(
        json.dumps(
            {
                "profile": "tabular-data-package",
                "resources": [
                    {
                        "name": "inline_res",
                        "schema": {"fields": [{"name": "dt", "type": "date", "constraints": {"required": False}}]},
                    }
                ],
            }
        ).encode(),
        "contracts/inline_dp.json",
    )
    inline_fields = adapter.extract_fields("contracts/inline_dp.json", inline_dp, bfs)
    assert len(inline_fields) == 1 and inline_fields[0].field == "dt"

    odcs_temporal = parse_contract_bytes(
        (
            b"apiVersion: v3.0.0\nkind: DataContract\nschema:\n  - name: ev\n    properties:\n"
            b"      - name: d1\n        logicalType: date\n"
            b"      - name: t1\n        logicalType: timestamp\n"
            b"      - name: s1\n        logicalType: string\n        logicalTypeOptions:\n          format: date-time\n"
        ),
        "contracts/odcs_temp.yaml",
    )
    tf = odcs_ad.extract_fields("contracts/odcs_temp.yaml", odcs_temporal, bfs)
    assert {f.field: f.field_format for f in tf} == {"d1": "date", "t1": "date-time", "s1": "date-time"}


def test_csv_profiler_streaming_naive_timestamps_and_git_probe(tmp_path: Path) -> None:
    bdir = tmp_path / "prof_bundle"
    bdir.mkdir()
    csv_text = "id,ts\n1,2026-01-02 10:30:00\n2,2026-01-05T12:00:00Z\n3,invalid-date\n"
    (bdir / "events.csv").write_text(csv_text, encoding="utf-8")

    bfs = BundleFS(root_dir=bdir)
    profiler = CSVDistributionProfiler()
    fields = [
        ContractField("c.json", "events", "ts", "datetime", True, field_format="date-time"),
    ]
    now = datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC)

    # Full read extracts min/max temporal (including naive tabular timestamp via allow_naive_utc=True)
    res_full = profiler.profile(bfs, "events.csv", fields=fields, max_rows=100, max_bytes=10_000, now=now)
    assert res_full.target_sha256 is not None
    assert res_full.observed_profile["row_count"] == 3
    assert res_full.observed_profile["observed_temporal"] == {
        "start": "2026-01-02T10:30:00Z",
        "end": "2026-01-05T12:00:00Z",
    }

    # Row truncation sets row_count=None and emits row-cap-reached
    res_row_cap = profiler.profile(bfs, "events.csv", fields=fields, max_rows=1, max_bytes=10_000, now=now)
    assert res_row_cap.observed_profile["row_count"] is None
    assert res_row_cap.observed_profile["checks"][0]["rule_id"] == "row-cap-reached"

    # Byte truncation sets target_sha256=None and emits byte-cap-reached
    res_byte_cap = profiler.profile(bfs, "events.csv", fields=fields, max_rows=100, max_bytes=20, now=now)
    assert res_byte_cap.target_sha256 is None
    assert any(c["rule_id"] == "byte-cap-reached" for c in res_byte_cap.observed_profile["checks"])

    # GitSubprocessRevisionProbe deterministic tree-hash fallback in non-git dir + clean git repo check
    sha1 = GitSubprocessRevisionProbe(bdir).probe_main_sha()
    assert len(sha1) == 64
    (bdir / ".odkn").mkdir()
    (bdir / ".odkn" / "ignored.json").write_text("{}", encoding="utf-8")
    assert resolve_git_main_sha(bdir) == sha1

    # Duplicate profiler registration rejected
    preg = default_profiler_registry()
    with pytest.raises(ValueError, match="already registered"):
        preg.register(profiler)

    # Optional clean git repo HEAD test if git is installed on host
    git_dir = tmp_path / "git_bundle"
    git_dir.mkdir()
    (git_dir / "index.md").write_text("---\ntitle: Git\n---\n", encoding="utf-8")
    init_res = subprocess.run(["git", "init", str(git_dir)], capture_output=True, check=False)
    if init_res.returncode == 0:
        subprocess.run(["git", "-C", str(git_dir), "config", "user.email", "t@example.org"], check=False)
        subprocess.run(["git", "-C", str(git_dir), "config", "user.name", "Test"], check=False)
        subprocess.run(["git", "-C", str(git_dir), "add", "."], check=False)
        commit_res = subprocess.run(["git", "-C", str(git_dir), "commit", "-m", "init"], capture_output=True, check=False)
        if commit_res.returncode == 0:
            git_sha = resolve_git_main_sha(git_dir)
            assert len(git_sha) in (40, 64)


def test_bounded_stream_full_sha256_staging_rollback_and_archive_catalog_export(
    tmp_path: Path,
    samples_dir: Path,
) -> None:
    import hashlib
    import json
    import zipfile

    from odkn import export_catalog_dirs, pack_bundle_tar_gz
    from odkn.adapters.fs_bundle import stage_and_replace_export_dir
    from odkn.adapters.jsonschema_validator import load_def_validator, load_default_validator

    # 1. Single-pass <= 256 KiB bounded stream full SHA-256 on a > 300 KiB CSV
    big_dir = tmp_path / "big_bundle"
    big_dir.mkdir()
    big_csv_bytes = b"id,val\n" + (b"1000,abcdef0123456789\n" * 17_000)
    assert len(big_csv_bytes) > 300 * 1024
    (big_dir / "big.csv").write_bytes(big_csv_bytes)
    expected_big_sha = hashlib.sha256(big_csv_bytes).hexdigest()

    bfs_big = BundleFS(root_dir=big_dir)
    with bfs_big.open_bounded_stream("big.csv", max_bytes=256 * 1024, compute_full_sha256=True) as bs:
        buf = bs.stream.read()
        assert len(buf) == 256 * 1024
        assert bs.truncated is True
        assert bs.total_size == len(big_csv_bytes)
        assert bs.full_sha256 == expected_big_sha

    # 2. stage_and_replace_export_dir boundary guards, two-phase replace, and rollback
    parent_src = tmp_path / "src_parent"
    bundle_src = parent_src / "my_bundle"
    bundle_src.mkdir(parents=True)
    (bundle_src / "index.md").write_text('---\nokf_version: "0.3"\ntitle: S\n---\n', encoding="utf-8")

    with pytest.raises(ValueError, match="filesystem root"):
        with stage_and_replace_export_dir(Path("/"), [bundle_src]):
            pass
    with pytest.raises(ValueError, match="must not equal"):
        with stage_and_replace_export_dir(bundle_src, [bundle_src]):
            pass
    with pytest.raises(ValueError, match="must not be nested inside"):
        with stage_and_replace_export_dir(bundle_src / "out", [bundle_src]):
            pass
    with pytest.raises(ValueError, match="must not be an ancestor"):
        with stage_and_replace_export_dir(parent_src, [bundle_src]):
            pass

    sym_out = tmp_path / "sym_out"
    real_target = tmp_path / "real_target"
    real_target.mkdir()
    sym_out.symlink_to(real_target)
    with pytest.raises(ValueError, match="symlink"):
        with stage_and_replace_export_dir(sym_out, [bundle_src]):
            pass

    out_dir = tmp_path / "catalog_out"
    with stage_and_replace_export_dir(out_dir, [bundle_src]) as w:
        w.write_text_atomic("v1.txt", "first")
    assert (out_dir / "v1.txt").read_text(encoding="utf-8") == "first"

    # Rollback on exception leaves prior v1.txt intact
    with pytest.raises(RuntimeError, match="boom"):
        with stage_and_replace_export_dir(out_dir, [bundle_src]) as w:
            w.write_text_atomic("v2.txt", "partial")
            raise RuntimeError("boom")
    assert (out_dir / "v1.txt").read_text(encoding="utf-8") == "first"
    assert not (out_dir / "v2.txt").exists()

    # Two-phase replacement swaps out stale files cleanly
    with stage_and_replace_export_dir(out_dir, [bundle_src]) as w:
        w.write_text_atomic("v2.txt", "second")
    assert not (out_dir / "v1.txt").exists()
    assert (out_dir / "v2.txt").read_text(encoding="utf-8") == "second"

    # 3. Stale-file deletion when a concept is elevated from TLP:CLEAR to TLP:AMBER
    elev_bundle = tmp_path / "elev_bundle"
    (elev_bundle / "datasets").mkdir(parents=True)
    (elev_bundle / "index.md").write_text(
        '---\nokf_version: "0.3"\ntitle: Elev\nx-odkn:\n  tlp_ceiling: "TLP:AMBER"\n---\n', encoding="utf-8"
    )
    (elev_bundle / "datasets" / "keep.md").write_text(
        '---\ntype: Dataset\ntitle: Keep\nstatus: active\ntags: ["TLP:CLEAR"]\n---\nKeep.\n', encoding="utf-8"
    )
    (elev_bundle / "datasets" / "toggle.md").write_text(
        '---\ntype: Dataset\ntitle: Toggle\nstatus: active\ntags: ["TLP:CLEAR"]\n---\nPublic first.\n', encoding="utf-8"
    )
    elev_out = tmp_path / "elev_out"
    r1 = export_catalog_dirs(
        elev_bundle, elev_out, allow_default_paths=False, now="2026-12-07T00:00:00Z"
    )
    assert r1.exported_concepts == 2

    (elev_bundle / "datasets" / "toggle.md").write_text(
        '---\ntype: Dataset\ntitle: Toggle\nstatus: active\ntags: ["TLP:AMBER"]\n---\nNow restricted.\n', encoding="utf-8"
    )
    r2 = export_catalog_dirs(
        elev_bundle, elev_out, allow_default_paths=False, now="2026-12-07T00:00:00Z"
    )
    assert r2.exported_concepts == 1 and r2.omitted_tlp == 1
    assert "toggle" not in (elev_out / "tables" / "catalog_nodes.ndjson").read_text(encoding="utf-8")

    # 4. Direct .tar.gz and .zip archive export + real Draft 2020-12 schema validation of manifest, nodes, and docs
    sample_lp = samples_dir / "lapaz_movilidad"
    tar_path = pack_bundle_tar_gz(sample_lp, tmp_path / "lapaz.tar.gz")
    tar_sha_before = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    tar_out = tmp_path / "tar_out"
    export_catalog_dirs(tar_path, tar_out, allow_default_paths=False, now="2026-12-07T00:00:00Z")
    assert hashlib.sha256(tar_path.read_bytes()).hexdigest() == tar_sha_before

    zip_path = tmp_path / "lapaz.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(sample_lp.rglob("*")):
            if fpath.is_file() and ".git" not in fpath.parts:
                zf.write(fpath, fpath.relative_to(sample_lp).as_posix())
    zip_out = tmp_path / "zip_out"
    export_catalog_dirs(zip_path, zip_out, allow_default_paths=False, now="2026-12-07T00:00:00Z")

    manifest_v = load_default_validator("odkn-catalog-export")
    node_v = load_def_validator("odkn-catalog-export", "catalogNodeRow")
    doc_v = load_def_validator("odkn-catalog-export", "docItem")
    manifest_obj = json.loads((zip_out / "catalog_manifest.json").read_text(encoding="utf-8"))
    assert list(manifest_v.iter_errors(manifest_obj)) == []
    for line in (zip_out / "tables" / "catalog_nodes.ndjson").read_text(encoding="utf-8").splitlines():
        assert list(node_v.iter_errors(json.loads(line))) == []
    for pack_meta in manifest_obj["packs"]["docs"]:
        pack_obj = json.loads((zip_out / pack_meta["path"]).read_text(encoding="utf-8"))
        for doc_obj in pack_obj["items"].values():
            assert list(doc_v.iter_errors(doc_obj)) == []
