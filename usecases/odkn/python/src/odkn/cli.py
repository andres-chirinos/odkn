"""ODKN v0.3 CLI (`odkn validate`, `odkn verify`, `odkn pack`, `odkn mcp serve`)."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime

import click

from .attestation import VerifyOptions, load_node_trust_config, verify_bundle_fs
from .mcp_server import MCPServer
from .models import SEVERITY_ERROR, sort_findings
from .packager import open_bundle, pack_bundle_tar_gz
from .validator import ValidationOptions, validate_bundle_fs
from .verifier import BundleVerifier


def _parse_now(now_str: str) -> datetime | None:
    if not now_str:
        return None
    s = now_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError as exc:
        raise click.ClickException(f"invalid --now RFC3339 timestamp {now_str!r}: {exc}") from exc


@click.group()
def main() -> None:
    """Open Data Knowledge Network (ODKN v0.3) CLI."""


@main.command("validate")
@click.argument("bundle_path")
@click.option("--schema", "schema_path", default="", help="Override odkn-frontmatter.schema.json")
@click.option("--access-schema", default="", help="Override odkn-access-descriptor.schema.json")
@click.option("--policy-schema", default="", help="Override odkn-governance-hint.schema.json")
@click.option("--manifest-schema", default="", help="Override odkn-manifest.schema.json")
@click.option("--verify", "verify_crypto", is_flag=True, help="Verify cryptographic attestations offline")
@click.option("--require-signed", is_flag=True, help="Fail if any concept lacks a valid attestation")
@click.option("--min-trust", default="discovery", help="Minimum trust profile (discovery|production|regulated)")
@click.option("--trust-config", default="", help="Path to node trust_providers.yaml")
@click.option("--now", "now_str", default="", help="Fixed UTC RFC3339 evaluation timestamp")
@click.option("--json", "as_json", is_flag=True, help="Output findings as JSON")
def validate_cmd(
    bundle_path: str,
    schema_path: str,
    access_schema: str,
    policy_schema: str,
    manifest_schema: str,
    verify_crypto: bool,
    require_signed: bool,
    min_trust: str,
    trust_config: str,
    now_str: str,
    as_json: bool,
) -> None:
    """Validate an OKF/ODKN bundle offline."""
    try:
        bfs = open_bundle(bundle_path)
    except Exception as exc:
        click.echo(f"error: {exc}", err=True)
        sys.exit(2)

    findings = validate_bundle_fs(
        bfs,
        ValidationOptions(
            schema_path=schema_path,
            access_schema_path=access_schema,
            policy_schema_path=policy_schema,
            manifest_schema_path=manifest_schema,
            min_trust=min_trust,
        ),
    )

    if verify_crypto or require_signed:
        eval_now = _parse_now(now_str)
        cfg = load_node_trust_config(trust_config)
        vres = verify_bundle_fs(
            bfs,
            VerifyOptions(
                node_config=cfg,
                require_signed=require_signed,
                min_trust=min_trust,
                now=eval_now,
            ),
        )
        findings.extend(vres.bundle_findings)
        for rep in vres.reports.values():
            findings.extend(rep.diagnostics)
        for rep in vres.access_reports.values():
            findings.extend(rep.diagnostics)
        for rep in vres.policy_reports.values():
            findings.extend(rep.diagnostics)

    sort_findings(findings)
    if as_json:
        click.echo(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            click.echo(f"[{f.severity}] {f.code} ({f.path}): {f.message}")

    if any(f.severity == SEVERITY_ERROR for f in findings):
        sys.exit(1)


@main.command("verify")
@click.argument("bundle_path")
@click.option("--concept", "concept_id", default="", help="Verify a single concept_id (one-shot)")
@click.option("--all", "verify_all_flag", is_flag=True, help="Verify all concepts in bundle (batch)")
@click.option("--stdin", "stdin_mode", is_flag=True, help="Persistent NDJSON worker reading stdin")
@click.option("--min-trust", default="discovery", help="Minimum trust profile (discovery|production|regulated)")
@click.option("--trust-config", default="", help="Path to node trust_providers.yaml")
@click.option("--now", "now_str", default="", help="Fixed UTC RFC3339 evaluation timestamp")
@click.option("--json", "as_json", is_flag=True, default=True, help="Output Verified Execution Plan as JSON")
def verify_cmd(
    bundle_path: str,
    concept_id: str,
    verify_all_flag: bool,
    stdin_mode: bool,
    min_trust: str,
    trust_config: str,
    now_str: str,
    as_json: bool,
) -> None:
    """Verify concepts offline and emit a fail-closed Verified Execution Plan."""
    modes = int(bool(concept_id)) + int(verify_all_flag) + int(stdin_mode)
    if modes != 1:
        click.echo("error: specify exactly one of --concept, --all, or --stdin", err=True)
        sys.exit(2)

    try:
        eval_now = _parse_now(now_str)
        cfg = load_node_trust_config(trust_config)
        verifier = BundleVerifier(bundle_path, min_trust=min_trust, node_config=cfg, now=eval_now)
    except Exception as exc:
        click.echo(f"error: {exc}", err=True)
        sys.exit(2)

    if concept_id:
        res = verifier.verify_concept(concept_id)
        if as_json:
            click.echo(json.dumps(res.to_dict(), indent=2))
        else:
            click.echo(f"concept={concept_id} ok={res.ok} tlp={res.effective_tlp}")
        sys.exit(0 if res.ok else 1)

    if verify_all_flag:
        results = verifier.verify_all()
        if as_json:
            click.echo(json.dumps([r.to_dict() for r in results], indent=2))
        else:
            for r in results:
                click.echo(f"concept={r.concept_id} ok={r.ok} tlp={r.effective_tlp}")
        sys.exit(0 if all(r.ok for r in results) else 1)

    # Persistent NDJSON worker mode (--stdin)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"ok": False, "error": f"invalid JSON request: {exc}"}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict):
            sys.stdout.write(json.dumps({"ok": False, "error": "request must be a JSON object"}) + "\n")
            sys.stdout.flush()
            continue
        req_id = req.get("id")
        action = req.get("action")
        if action == "reload":
            verifier.reload()
            payload = {"ok": not verifier.index_sig_invalid, "action": "reload"}
            if req_id is not None:
                payload["id"] = req_id
            sys.stdout.write(json.dumps(payload) + "\n")
            sys.stdout.flush()
            continue
        if action == "all":
            payload = {"results": [r.to_dict() for r in verifier.verify_all()]}
            if req_id is not None:
                payload["id"] = req_id
            sys.stdout.write(json.dumps(payload) + "\n")
            sys.stdout.flush()
            continue
        cid = str(req.get("concept_id") or "")
        out = verifier.verify_concept(cid).to_dict()
        if req_id is not None:
            out["id"] = req_id
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()


@main.command("pack")
@click.argument("bundle_path")
@click.option("-o", "--output", "out_path", required=True, help="Output .tar.gz archive path")
def pack_cmd(bundle_path: str, out_path: str) -> None:
    """Package bundle into a portable .tar.gz preserving .odkn/ and excluding .git/."""
    pack_bundle_tar_gz(bundle_path, out_path)


@main.group("mcp")
def mcp_group() -> None:
    """Local offline MCP server commands."""


@mcp_group.command("serve")
@click.option("--bundle", "bundle_path", required=True, help="Path to bundle directory or .tar.gz/.zip")
@click.option("--min-trust", default="discovery", help="Minimum trust profile (discovery|production|regulated)")
@click.option("--trust-config", default="", help="Path to node trust_providers.yaml")
def mcp_serve_cmd(bundle_path: str, min_trust: str, trust_config: str) -> None:
    """Serve ODKN bundle over MCP stdio (100% offline)."""
    cfg = load_node_trust_config(trust_config)
    srv = MCPServer(bundle_path=bundle_path, min_trust=min_trust, node_config=cfg, err_writer=sys.stderr)
    srv.serve_stdio(sys.stdin, sys.stdout)
