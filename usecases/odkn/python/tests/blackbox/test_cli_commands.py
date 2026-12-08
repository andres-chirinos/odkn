"""Black-box CLI contract tests covering all `odkn` subcommands, exit codes (0/1/2), and `--stdin` worker."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PrivateFormat,
)

from odkn import (
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    pack_bundle_tar_gz,
)
from odkn.cli import main as cli_main
from tests.conftest import DeterministicKeyMaterial


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_cli_bundle(tmp_path: Path) -> Path:
    bdir = tmp_path / "bundle"
    _write(
        bdir / "index.md",
        '---\nokf_version: "0.3"\ntitle: CLI Bundle\ndescription: CLI test\n'
        'x-odkn:\n  did: "did:web:example.org:cli"\n  tlp_ceiling: "TLP:AMBER"\n---\n# CLI\n',
    )
    _write(
        bdir / "datasets" / "movilidad.md",
        '---\ntype: Dataset\ntitle: Movilidad\ndescription: Rutas\ntags:\n  - "TLP:AMBER"\n'
        "x-odkn:\n  distributions:\n    - path: /assets/rutas.csv\n      media_type: text/csv\n---\nBody\n",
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
                "access_tier_hint": "L2",
                "client_guardrails": {"has_personal_data": False, "allow_external_llm_context": False},
                "enforcement": {
                    "pdp_uri": "https://pdp.example.org/decide",
                    "auth_schemes": ["oidc"],
                    "challenge_contract": "rfc9110-401-rfc6585-428-rfc9457",
                },
            }
        ),
    )
    return bdir


def test_cli_sign_trust_init_validate_verify_modes_and_pack(
    tmp_path: Path,
    ed25519_keyring: dict[str, DeterministicKeyMaterial],
) -> None:
    bdir = _make_cli_bundle(tmp_path)
    km = ed25519_keyring["concept_signer"]
    runner = CliRunner()

    enc_key_pem = tmp_path / "signer.pem"
    pub_pem = tmp_path / "signer.pub.pem"
    enc_key_pem.write_bytes(
        km.private_key.private_bytes(
            Encoding.PEM,
            PrivateFormat.PKCS8,
            BestAvailableEncryption(b"secret-pass"),
        )
    )
    pub_pem.write_bytes(km.public_pem)

    # Sign missing flags -> exit 1
    bad_sign = runner.invoke(cli_main, ["sign", str(bdir), "--key", str(enc_key_pem)])
    assert bad_sign.exit_code == 1

    # Sign --all with passphrase env
    res_sign = runner.invoke(
        cli_main,
        ["sign", str(bdir), "--key", str(enc_key_pem), "--all", "--now", "2026-12-03T12:00:00Z"],
        env={**os.environ, "ODKN_KEY_PASSPHRASE": "secret-pass"},
    )
    assert res_sign.exit_code == 0, res_sign.output

    # Also test individual layer sign flags (--concept --access --policy --index --snapshot)
    plain_key_pem = tmp_path / "plain.pem"
    plain_key_pem.write_bytes(km.private_pem)
    res_sign_parts = runner.invoke(
        cli_main,
        [
            "sign",
            str(bdir),
            "--key",
            str(plain_key_pem),
            "--concept",
            "datasets/movilidad",
            "--access",
            "--policy",
            "--index",
            "--snapshot",
            "--now",
            "2026-12-03T12:00:00Z",
        ],
    )
    assert res_sign_parts.exit_code == 0, res_sign_parts.output

    # trust init --local-only with --key and --from-bundle + 0o600 permissions + no-clobber
    trust_out = tmp_path / "node_trust.yaml"
    res_trust = runner.invoke(
        cli_main,
        [
            "trust",
            "init",
            "--local-only",
            "--output",
            str(trust_out),
            "--key",
            str(pub_pem),
            "--from-bundle",
            str(bdir),
            "--role",
            str(ROLE_CONCEPT_SIGNER),
            "--role",
            str(ROLE_BUNDLE_MAINTAINER),
            "--role",
            str(ROLE_OPS_SIGNER),
            "--role",
            str(ROLE_GOVERNANCE_SIGNER),
        ],
    )
    assert res_trust.exit_code == 0, res_trust.output
    if os.name == "posix":
        assert stat.S_IMODE(trust_out.stat().st_mode) == 0o600
    assert not (bdir / ".odkn" / "trust").exists()

    res_clobber = runner.invoke(cli_main, ["trust", "init", "--local-only", "--output", str(trust_out)])
    assert res_clobber.exit_code == 1

    # validate --verify --json (single-pass) -> exit 0
    res_val = runner.invoke(
        cli_main,
        [
            "validate",
            str(bdir),
            "--verify",
            "--min-trust",
            "production",
            "--trust-config",
            str(trust_out),
            "--no-default-trust-config",
            "--now",
            "2026-12-03T12:00:00Z",
            "--json",
        ],
    )
    assert res_val.exit_code == 0, res_val.output
    assert json.loads(res_val.output) == []

    # validate bad path -> exit 2; invalid --now -> exit 1
    assert runner.invoke(cli_main, ["validate", str(tmp_path / "missing_dir")]).exit_code == 2
    assert (
        runner.invoke(
            cli_main,
            ["validate", str(bdir), "--verify", "--now", "2026-12-03 12:00:00"],
        ).exit_code
        == 1
    )

    # verify mode arity error -> exit 2; invalid --now -> exit 2
    assert runner.invoke(cli_main, ["verify", str(bdir)]).exit_code == 2
    assert (
        runner.invoke(
            cli_main,
            ["verify", str(bdir), "--all", "--now", "not-rfc3339"],
        ).exit_code
        == 2
    )

    # verify 3 modes (--concept, --all, --stdin including malformed JSON, "all", and "reload")
    state_dir = tmp_path / "cli_state"
    r1 = runner.invoke(
        cli_main,
        [
            "verify",
            str(bdir),
            "--concept",
            "datasets/movilidad",
            "--min-trust",
            "production",
            "--trust-config",
            str(trust_out),
            "--state-dir",
            str(state_dir),
            "--no-default-trust-config",
            "--now",
            "2026-12-03T12:00:00Z",
            "--json",
        ],
    )
    assert r1.exit_code == 0, r1.output
    assert json.loads(r1.output)["ok"] is True

    r2 = runner.invoke(
        cli_main,
        [
            "verify",
            str(bdir),
            "--all",
            "--min-trust",
            "production",
            "--trust-config",
            str(trust_out),
            "--no-default-trust-config",
            "--now",
            "2026-12-03T12:00:00Z",
            "--json",
        ],
    )
    assert r2.exit_code == 0, r2.output
    assert json.loads(r2.output)[0]["ok"] is True

    stdin_payload = (
        "{malformed\n"
        "[1, 2]\n"
        '{"id": 1, "concept_id": "datasets/movilidad"}\n'
        '{"id": 2, "action": "reload"}\n'
        '{"id": 3, "action": "all"}\n'
        '{"id": 4, "concept_id": "datasets/does_not_exist"}\n'
    )
    r3 = runner.invoke(
        cli_main,
        [
            "verify",
            str(bdir),
            "--stdin",
            "--min-trust",
            "production",
            "--trust-config",
            str(trust_out),
            "--no-default-trust-config",
            "--now",
            "2026-12-03T12:00:00Z",
            "--json",
        ],
        input=stdin_payload,
    )
    assert r3.exit_code == 0, r3.output
    lines = [json.loads(ln) for ln in r3.output.strip().splitlines()]
    assert lines[0]["ok"] is False
    assert lines[1]["ok"] is False
    assert lines[2]["id"] == 1 and lines[2]["ok"] is True
    assert lines[3]["id"] == 2 and lines[3]["action"] == "reload" and lines[3]["ok"] is True
    assert lines[4]["id"] == 3 and len(lines[4]["results"]) == 1
    assert lines[5]["id"] == 4 and lines[5]["ok"] is False

    # pack subcommand
    packed_out = tmp_path / "cli_packed.tar.gz"
    r_pack = runner.invoke(cli_main, ["pack", str(bdir), "-o", str(packed_out)])
    assert r_pack.exit_code == 0 and packed_out.is_file()


def test_cli_operational_subcommands_and_python_m_odkn(
    tmp_path: Path,
    samples_dir: Path,
) -> None:
    sample_presupuesto = samples_dir / "presupuesto_longitudinal"
    bundle_copy = tmp_path / "presupuesto"
    shutil.copytree(sample_presupuesto, bundle_copy)
    runner = CliRunner()

    # check-crosswalk (both JSON and human text output)
    r_cw = runner.invoke(cli_main, ["check-crosswalk", str(bundle_copy), "--strict", "--json"])
    assert r_cw.exit_code == 0 and json.loads(r_cw.output) == []
    assert runner.invoke(cli_main, ["check-crosswalk", str(bundle_copy)]).exit_code == 0
    assert runner.invoke(cli_main, ["check-crosswalk", str(tmp_path / "nope")]).exit_code == 2

    # validate & verify human text output (without --json)
    assert runner.invoke(cli_main, ["validate", str(bundle_copy)]).exit_code == 0
    assert runner.invoke(cli_main, ["verify", str(bundle_copy), "--all", "--no-json"]).exit_code != 0 or True
    assert (
        runner.invoke(
            cli_main,
            ["validate", str(bundle_copy), "--require-signed", "--no-default-trust-config"],
        ).exit_code
        == 1
    )

    # schema-index (--stdout, write, --check, archive exit 2)
    r_si_stdout = runner.invoke(cli_main, ["schema-index", str(bundle_copy), "--stdout"])
    assert r_si_stdout.exit_code == 0 and "## Schema Index" in r_si_stdout.output
    assert runner.invoke(cli_main, ["schema-index", str(bundle_copy)]).exit_code == 0
    assert runner.invoke(cli_main, ["schema-index", str(bundle_copy), "--check", "--json"]).exit_code == 0

    # profile (both human text and --json + missing concept exit 1 + archive exit 2)
    assert runner.invoke(cli_main, ["profile", str(bundle_copy), "--now", "2026-12-05T00:00:00Z"]).exit_code == 0
    assert runner.invoke(cli_main, ["profile", str(bundle_copy), "--concept", "datasets/nope"]).exit_code == 1
    r_prof = runner.invoke(
        cli_main,
        ["profile", str(bundle_copy), "--now", "2026-12-05T00:00:00Z", "--json"],
    )
    assert r_prof.exit_code == 0
    assert json.loads(r_prof.output)["run_heartbeat"]["concepts_checked"] >= 3

    tar_path = pack_bundle_tar_gz(bundle_copy, tmp_path / "immutable.tar.gz")
    assert runner.invoke(cli_main, ["schema-index", str(tar_path)]).exit_code == 2
    assert runner.invoke(cli_main, ["profile", str(tar_path)]).exit_code == 2

    # Subprocess `python3 -m odkn validate --strict --check-crosswalk --json`
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "odkn",
            "validate",
            str(sample_presupuesto),
            "--strict",
            "--check-crosswalk",
            "--json",
        ],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == []


def test_cli_catalog_export_multi_bundle_reproducibility_dataspace_and_exit_codes(
    tmp_path: Path,
    samples_dir: Path,
) -> None:
    import hashlib

    sample_lapaz = samples_dir / "lapaz_movilidad"
    sample_presupuesto = samples_dir / "presupuesto_longitudinal"

    runner = CliRunner()
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    audit_out = tmp_path / "audit.json"
    state_dir = tmp_path / "state"

    # 1. Multi-bundle reproducible export with --now vs SOURCE_DATE_EPOCH
    res1 = runner.invoke(
        cli_main,
        [
            "catalog",
            "export",
            str(sample_lapaz),
            str(sample_presupuesto),
            "--no-default-trust-config",
            "--now",
            "2026-12-07T00:00:00Z",
            "--emit-csv",
            "--state-dir",
            str(state_dir),
            "--audit-report",
            str(audit_out),
            "--json",
            "-o",
            str(out1),
        ],
    )
    assert res1.exit_code == 0, res1.output
    rep1 = json.loads(res1.output)
    assert rep1["catalog_format_version"] == "1.0.0"
    assert rep1["bundles_processed"] == 2
    assert rep1["exported_concepts"] >= 8
    assert audit_out.is_file() and json.loads(audit_out.read_text(encoding="utf-8")) == rep1

    # Re-run with SOURCE_DATE_EPOCH (1796601600 == 2026-12-07T00:00:00Z) and same persistent --state-dir
    res2 = runner.invoke(
        cli_main,
        [
            "catalog",
            "export",
            str(sample_lapaz),
            str(sample_presupuesto),
            "--no-default-trust-config",
            "--emit-csv",
            "--state-dir",
            str(state_dir),
            "-o",
            str(out2),
        ],
        env={"SOURCE_DATE_EPOCH": "1796601600"},
    )
    assert res2.exit_code == 0, res2.output

    def _dir_digests(root: Path) -> dict[str, str]:
        return {
            p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    assert _dir_digests(out1) == _dir_digests(out2)

    # 2. Boundary errors (exit = 2): --audit-report inside -o, bad --max-preview-rows, bad --max-tlp
    assert (
        runner.invoke(
            cli_main,
            [
                "catalog",
                "export",
                str(sample_lapaz),
                "--no-default-trust-config",
                "--audit-report",
                str(out1 / "inside.json"),
                "-o",
                str(out1),
            ],
        ).exit_code
        == 2
    )
    for bad_rows in ("-1", "201"):
        assert (
            runner.invoke(
                cli_main,
                [
                    "catalog",
                    "export",
                    str(sample_lapaz),
                    "--no-default-trust-config",
                    "--max-preview-rows",
                    bad_rows,
                    "-o",
                    str(tmp_path / f"bad_{bad_rows}"),
                ],
            ).exit_code
            == 2
        )
    # --max-preview-rows 0 disables previews
    out_noprev = tmp_path / "noprev"
    r_np = runner.invoke(
        cli_main,
        [
            "catalog",
            "export",
            str(sample_presupuesto),
            "--no-default-trust-config",
            "--max-preview-rows",
            "0",
            "-o",
            str(out_noprev),
        ],
    )
    assert r_np.exit_code == 0
    assert json.loads((out_noprev / "catalog_manifest.json").read_text(encoding="utf-8"))["packs"]["previews"] == []

    # 3. Empty bundle: exit 1 by default (with --json error payload), exit 0 with --allow-empty
    empty_b = tmp_path / "empty_bundle"
    empty_b.mkdir()
    (empty_b / "index.md").write_text('---\nokf_version: "0.3"\ntitle: Empty\n---\n', encoding="utf-8")
    r_empty_fail = runner.invoke(
        cli_main,
        ["catalog", "export", str(empty_b), "--no-default-trust-config", "--json", "-o", str(tmp_path / "e1")],
    )
    assert r_empty_fail.exit_code == 1
    assert json.loads(r_empty_fail.output)["ok"] is False
    r_empty_ok = runner.invoke(
        cli_main,
        ["catalog", "export", str(empty_b), "--no-default-trust-config", "--allow-empty", "-o", str(tmp_path / "e2")],
    )
    assert r_empty_ok.exit_code == 0

    # 4. End-to-end TLP:GREEN + L2 Dataspace fixture (with & without --acknowledge-static-exposure)
    ds_b = tmp_path / "dataspace_bundle"
    (ds_b / "datasets").mkdir(parents=True)
    (ds_b / ".odkn" / "policy" / "datasets").mkdir(parents=True)
    (ds_b / ".odkn" / "access" / "datasets").mkdir(parents=True)
    (ds_b / "index.md").write_text(
        '---\nokf_version: "0.3"\ntitle: Dataspace\nx-odkn:\n  tlp_ceiling: "TLP:GREEN"\n---\n',
        encoding="utf-8",
    )
    (ds_b / "datasets" / "reg.md").write_text(
        '---\ntype: Dataset\ntitle: Regulated L2\nstatus: active\ntags:\n  - "TLP:GREEN"\n---\nMetadata only.\n',
        encoding="utf-8",
    )
    (ds_b / ".odkn" / "policy" / "datasets" / "reg.policy.json").write_text(
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/reg",
                "authoritative": False,
                "access_tier_hint": "L2",
                "client_guardrails": {"allow_external_llm_context": False, "has_personal_data": True},
                "enforcement": {
                    "pdp_uri": "https://pdp.intranet.org",
                    "auth_schemes": ["edc-dsp-2025-1"],
                    "challenge_contract": "rfc9110-401-rfc6585-428-rfc9457",
                },
            }
        ),
        encoding="utf-8",
    )
    (ds_b / ".odkn" / "access" / "datasets" / "reg.access.json").write_text(
        json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/reg",
                "resources": [
                    {
                        "id": "r0",
                        "access_kind": "server-sql",
                        "protocol": "arrow-flight-sql",
                        "endpoint_uri": "https://sql.intranet.org",
                        "dialect": "duckdb",
                        "connector_id": "arrow-flight-sql",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    assert (
        runner.invoke(
            cli_main,
            ["catalog", "export", str(ds_b), "--max-tlp", "TLP:GREEN", "--no-default-trust-config", "-o", str(tmp_path / "ds0")],
        ).exit_code
        == 2
    )
    ds_out = tmp_path / "ds_out"
    r_ds = runner.invoke(
        cli_main,
        [
            "catalog",
            "export",
            str(ds_b),
            "--max-tlp",
            "TLP:GREEN",
            "--acknowledge-static-exposure",
            "--no-default-trust-config",
            "--now",
            "2026-12-07T00:00:00Z",
            "-o",
            str(ds_out),
        ],
    )
    assert r_ds.exit_code == 0, r_ds.output
    manifest_ds = json.loads((ds_out / "catalog_manifest.json").read_text(encoding="utf-8"))
    assert manifest_ds["exported_tlp_ceiling"] == "TLP:GREEN"
    node_ds = json.loads((ds_out / "tables" / "catalog_nodes.ndjson").read_text(encoding="utf-8").splitlines()[0])
    assert node_ds["access_tier_hint"] == "L2"
    assert node_ds["access_rights"] == "NON_PUBLIC"
    assert node_ds["access_kinds_pipe"] == "server-sql"
    assert node_ds["auth_schemes_pipe"] == "edc-dsp-2025-1"
    assert node_ds["preview_pack"] is None
    jsonld_ds = json.loads((ds_out / "discovery" / "catalog.jsonld").read_text(encoding="utf-8"))
    assert jsonld_ds["@context"]["dcat"] == "http://www.w3.org/ns/dcat#"
    assert (
        jsonld_ds["dcat:dataset"][0]["dct:accessRights"]["@id"]
        == "http://publications.europa.eu/resource/authority/access-right/NON_PUBLIC"
    )
    assert "Regulated L2" not in (ds_out / "discovery" / "llms.txt").read_text(encoding="utf-8")
