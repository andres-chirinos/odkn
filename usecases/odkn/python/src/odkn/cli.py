"""ODKN v0.3 CLI (`odkn validate`, `odkn verify`, `odkn sign`, `odkn pack`, `odkn trust`, `odkn mcp`)."""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import click
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from .attestation import (
    VerifyOptions,
    ed25519_key_id,
    load_node_trust_config,
    sign_artifact_ed25519,
    sign_bundle_layers,
    sign_concept_ed25519,
    sign_index_ed25519,
    sign_snapshot_ed25519,
    verify_bundle_fs,
)
from .contracts import ContractParseError, sync_schema_indexes
from .crosswalk import validate_crosswalks_and_variables
from .mcp_server import MCPServer
from .models import (
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_CUSTODIAN,
    ATTESTATION_ROLE_OBSERVER,
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    sort_findings,
)
from .packager import open_bundle, pack_bundle_tar_gz
from .profiler import (
    DEFAULT_PROFILE_MAX_BYTES,
    DEFAULT_PROFILE_MAX_ROWS,
    profile_bundle_dir,
)
from .validator import ValidationOptions, validate_bundle_fs
from .verifier import BundleVerifier


def _parse_rfc3339(ts_str: str, opt_name: str = "--now") -> datetime | None:
    if not ts_str:
        return None
    s = ts_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError as exc:
        raise click.ClickException(f"invalid {opt_name} RFC3339 timestamp {ts_str!r}: {exc}") from exc


def _load_ed25519_private_key(key_path: str) -> Ed25519PrivateKey:
    raw = Path(key_path).read_bytes()
    env_pass = os.environ.get("ODKN_KEY_PASSPHRASE")
    password: bytes | None = env_pass.encode("utf-8") if env_pass is not None else None
    try:
        key = load_pem_private_key(raw, password=password)
    except TypeError:
        pw = click.prompt("Key passphrase", hide_input=True)
        key = load_pem_private_key(raw, password=pw.encode("utf-8"))
    if not isinstance(key, Ed25519PrivateKey):
        raise click.ClickException("only Ed25519 PKCS#8 private keys are supported")
    return key


def _public_key_to_kid(pub_path: str) -> str:
    raw = Path(pub_path).read_bytes()
    key = load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise click.ClickException(f"only Ed25519 public keys are supported: {pub_path}")
    return f"ed25519:{key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()}"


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
@click.option("--state-dir", default="", help="Directory for monotonic anti-rollback snapshot state")
@click.option("--no-default-trust-config", is_flag=True, help="Do not load ~/.config/odkn/trust_providers.yaml")
@click.option("--now", "now_str", default="", help="Fixed UTC RFC3339 evaluation timestamp")
@click.option("--strict", "strict_mode", is_flag=True, help="Exit 1 on any error or warning")
@click.option("--check-crosswalk", is_flag=True, help="Also validate Crosswalk CSVs and Variable bindings")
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
    state_dir: str,
    no_default_trust_config: bool,
    now_str: str,
    strict_mode: bool,
    check_crosswalk: bool,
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
            check_crosswalk=check_crosswalk,
        ),
    )

    if verify_crypto or require_signed:
        eval_now = _parse_rfc3339(now_str, "--now")
        try:
            cfg = load_node_trust_config(trust_config, allow_default_paths=not no_default_trust_config)
        except Exception as exc:
            click.echo(f"error: {exc}", err=True)
            sys.exit(2)
        vres = verify_bundle_fs(
            bfs,
            VerifyOptions(
                node_config=cfg,
                require_signed=require_signed,
                min_trust=min_trust,
                now=eval_now,
                state_dir=Path(state_dir) if state_dir else None,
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

    if any(f.severity == SEVERITY_ERROR for f in findings) or (
        strict_mode and any(f.severity == SEVERITY_WARNING for f in findings)
    ):
        sys.exit(1)


@main.command("verify")
@click.argument("bundle_path")
@click.option("--concept", "concept_id", default="", help="Verify a single concept_id (one-shot)")
@click.option("--all", "verify_all_flag", is_flag=True, help="Verify all concepts in bundle (batch)")
@click.option("--stdin", "stdin_mode", is_flag=True, help="Persistent NDJSON worker reading stdin")
@click.option("--min-trust", default="discovery", help="Minimum trust profile (discovery|production|regulated)")
@click.option("--trust-config", default="", help="Path to node trust_providers.yaml")
@click.option("--state-dir", default="", help="Directory for monotonic anti-rollback snapshot state")
@click.option("--no-default-trust-config", is_flag=True, help="Do not load ~/.config/odkn/trust_providers.yaml")
@click.option("--now", "now_str", default="", help="Fixed UTC RFC3339 evaluation timestamp")
@click.option("--json", "as_json", is_flag=True, default=True, help="Output Verified Execution Plan as JSON")
def verify_cmd(
    bundle_path: str,
    concept_id: str,
    verify_all_flag: bool,
    stdin_mode: bool,
    min_trust: str,
    trust_config: str,
    state_dir: str,
    no_default_trust_config: bool,
    now_str: str,
    as_json: bool,
) -> None:
    """Verify concepts offline and emit a fail-closed Verified Execution Plan."""
    modes = int(bool(concept_id)) + int(verify_all_flag) + int(stdin_mode)
    if modes != 1:
        click.echo("error: specify exactly one of --concept, --all, or --stdin", err=True)
        sys.exit(2)

    try:
        eval_now = _parse_rfc3339(now_str, "--now")
        cfg = load_node_trust_config(trust_config, allow_default_paths=not no_default_trust_config)
        verifier = BundleVerifier(
            bundle_path,
            min_trust=min_trust,
            node_config=cfg,
            now=eval_now,
            state_dir=Path(state_dir) if state_dir else None,
            allow_default_paths=not no_default_trust_config,
        )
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
            payload = {
                "ok": not (verifier.index_sig_invalid or verifier.snapshot_invalid),
                "action": "reload",
                "snapshot_valid_end": verifier.snapshot_valid_end,
            }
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


@main.command("sign")
@click.argument("bundle_path")
@click.option("--key", "key_path", required=True, help="Path to Ed25519 PKCS#8 PEM private key")
@click.option("--key-id", default="", help="Override keyid (defaults to ed25519:<pub_hex>)")
@click.option("--concept", "concepts", multiple=True, help="Concept ID to sign (repeatable)")
@click.option("--index", "sign_idx", is_flag=True, help="Sign index.md -> index.sig.json")
@click.option("--access", "sign_access", is_flag=True, help="Sign Layer 2 .access.json for selected --concept(s)")
@click.option("--policy", "sign_policy", is_flag=True, help="Sign Layer 3 .policy.json for selected --concept(s)")
@click.option("--snapshot", "sign_snap", is_flag=True, help="Sign snapshot.sig.json")
@click.option("--all", "sign_all", is_flag=True, help="Sign all concepts, existing layers, index, and snapshot")
@click.option(
    "--role",
    "attestation_role",
    type=click.Choice([ATTESTATION_ROLE_CUSTODIAN, ATTESTATION_ROLE_CURATOR, ATTESTATION_ROLE_OBSERVER]),
    default=ATTESTATION_ROLE_CUSTODIAN,
    help="Attestation role recorded in DSSE predicate",
)
@click.option("--expires-at", "expires_str", default="", help="UTC RFC3339 expiration timestamp")
@click.option("--generation", default=1, type=int, help="Monotonic generation number (>= 1)")
@click.option("--now", "now_str", default="", help="Fixed UTC RFC3339 signing timestamp")
def sign_cmd(
    bundle_path: str,
    key_path: str,
    key_id: str,
    concepts: tuple[str, ...],
    sign_idx: bool,
    sign_access: bool,
    sign_policy: bool,
    sign_snap: bool,
    sign_all: bool,
    attestation_role: str,
    expires_str: str,
    generation: int,
    now_str: str,
) -> None:
    """Sign ODKN bundle layers offline using Ed25519 DSSE v1.0."""
    if not (sign_all or concepts or sign_idx or sign_access or sign_policy or sign_snap):
        raise click.ClickException("specify at least one of --all, --concept, --index, --access, --policy, or --snapshot")

    priv = _load_ed25519_private_key(key_path)
    kid = key_id or ed25519_key_id(priv)
    now_dt = _parse_rfc3339(now_str, "--now")
    exp_dt = _parse_rfc3339(expires_str, "--expires-at")

    written: list[Path] = []
    if sign_all:
        res_map = sign_bundle_layers(
            bundle_path,
            priv,
            key_id=kid,
            generation=generation,
            expires_at=exp_dt,
            now=now_dt,
            attestation_role=attestation_role,
        )
        written.extend(res_map.values())
    else:
        for cid in concepts:
            rel = cid if cid.endswith(".md") else f"{cid}.md"
            written.append(sign_concept_ed25519(
                bundle_path, rel, priv, kid,
                now=now_dt, attestation_role=attestation_role, expires_at=exp_dt, generation=generation,
            ))
            clean_cid = rel.removesuffix(".md")
            if sign_access:
                written.append(sign_artifact_ed25519(
                    bundle_path, clean_cid, "access", priv, kid,
                    attestation_role=attestation_role, now=now_dt, expires_at=exp_dt, generation=generation,
                ))
            if sign_policy:
                written.append(sign_artifact_ed25519(
                    bundle_path, clean_cid, "policy", priv, kid,
                    attestation_role=attestation_role, now=now_dt, expires_at=exp_dt, generation=generation,
                ))
        if sign_idx:
            written.append(sign_index_ed25519(
                bundle_path, priv, kid, now=now_dt, expires_at=exp_dt, generation=generation,
            ))
        if sign_snap:
            written.append(sign_snapshot_ed25519(
                bundle_path, priv, kid, expires_at=exp_dt, generation=generation, now=now_dt,
            ))

    for p in written:
        click.echo(str(p))


@main.command("pack")
@click.argument("bundle_path")
@click.option("-o", "--output", "out_path", required=True, help="Output .tar.gz archive path")
def pack_cmd(bundle_path: str, out_path: str) -> None:
    """Package bundle into a portable .tar.gz preserving .odkn/ and excluding .git/."""
    pack_bundle_tar_gz(bundle_path, out_path)


@main.group("trust")
def trust_group() -> None:
    """Manage local node trust configuration."""


@trust_group.command("init")
@click.option("--local-only", is_flag=True, required=True, help="Initialize offline localpubkey-only trust config")
@click.option("-o", "--output", "out_path", default="", help="Output YAML path (defaults to ~/.config/odkn/trust_providers.yaml)")
@click.option("--key", "pub_keys", multiple=True, help="Path to Ed25519 PEM public key (repeatable)")
@click.option("--subject", "subjects", multiple=True, help="Explicit ed25519:<hex> public key ID (repeatable)")
@click.option("--role", "roles", multiple=True, help="Signer role to grant (repeatable)")
@click.option(
    "--entity-type",
    type=click.Choice(["individual", "institution", "automation"]),
    default="individual",
    help="Entity type assigned to localpubkey signers",
)
@click.option("--from-bundle", default="", help="Optional bundle path to import ed25519 keyids from existing attestations")
@click.option("--force", is_flag=True, help="Overwrite existing trust_providers.yaml")
def trust_init_cmd(
    local_only: bool,
    out_path: str,
    pub_keys: tuple[str, ...],
    subjects: tuple[str, ...],
    roles: tuple[str, ...],
    entity_type: str,
    from_bundle: str,
    force: bool,
) -> None:
    """Initialize a node-level localpubkey trust_providers.yaml offline."""
    _ = local_only
    target = Path(out_path) if out_path else (Path.home() / ".config" / "odkn" / "trust_providers.yaml")
    if target.exists() and not force:
        raise click.ClickException(f"refusing to overwrite existing {target} without --force")

    collected_keys: list[str] = []
    for kp in pub_keys:
        kid = _public_key_to_kid(kp)
        if kid not in collected_keys:
            collected_keys.append(kid)
    for subj in subjects:
        if subj not in collected_keys:
            collected_keys.append(subj)

    if from_bundle:
        bfs = open_bundle(from_bundle)
        for rel in bfs.list_files(".odkn/attestations"):
            if not rel.endswith(".sig.json"):
                continue
            try:
                doc = json.loads(bfs.read_bytes(rel).decode("utf-8"))
                entries = doc.get("attestations") or ([doc["attestation"]] if "attestation" in doc else [])
                for entry in entries:
                    env = entry.get("envelope") if isinstance(entry, dict) else None
                    for sig in (env.get("signatures") if isinstance(env, dict) else []) or []:
                        kid = str(sig.get("keyid") or "")
                        if kid.startswith("ed25519:") and kid not in collected_keys:
                            collected_keys.append(kid)
            except Exception:
                continue

    effective_roles = list(roles) if roles else [ROLE_CONCEPT_SIGNER, ROLE_BUNDLE_MAINTAINER]
    doc_out = {
        "providers": {
            "localpubkey": {
                "enabled": True,
                "entity_type": entity_type,
                "roles": effective_roles,
                "public_keys": collected_keys,
            }
        }
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(doc_out, sort_keys=False), encoding="utf-8")
    os.chmod(target, 0o600)
    click.echo(str(target))


@main.group("mcp")
def mcp_group() -> None:
    """Local offline MCP server commands."""


@mcp_group.command("serve")
@click.option("--bundle", "bundle_path", required=True, help="Path to bundle directory or .tar.gz/.zip")
@click.option("--min-trust", default="discovery", help="Minimum trust profile (discovery|production|regulated)")
@click.option("--trust-config", default="", help="Path to node trust_providers.yaml")
@click.option("--state-dir", default="", help="Directory for monotonic anti-rollback snapshot state")
@click.option("--no-default-trust-config", is_flag=True, help="Do not load ~/.config/odkn/trust_providers.yaml")
def mcp_serve_cmd(
    bundle_path: str,
    min_trust: str,
    trust_config: str,
    state_dir: str,
    no_default_trust_config: bool,
) -> None:
    """Serve ODKN bundle over MCP stdio (100% offline)."""
    cfg = load_node_trust_config(trust_config, allow_default_paths=not no_default_trust_config)
    srv = MCPServer(
        bundle_path=bundle_path,
        min_trust=min_trust,
        node_config=cfg,
        err_writer=sys.stderr,
        state_dir=Path(state_dir) if state_dir else None,
        allow_default_paths=not no_default_trust_config,
    )
    srv.serve_stdio(sys.stdin, sys.stdout)


@main.command("check-crosswalk")
@click.argument("bundle_path")
@click.option("--strict", "strict_mode", is_flag=True, help="Exit 1 on any error or warning")
@click.option("--json", "as_json", is_flag=True, help="Output findings as JSON")
def check_crosswalk_cmd(bundle_path: str, strict_mode: bool, as_json: bool) -> None:
    """Validate Crosswalk CSV invariants and Variable contract bindings offline."""
    try:
        bfs = open_bundle(bundle_path)
    except Exception as exc:
        click.echo(f"error: {exc}", err=True)
        sys.exit(2)

    findings = validate_crosswalks_and_variables(bfs)
    if as_json:
        click.echo(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            click.echo(f"[{f.severity}] {f.code} ({f.path}): {f.message}")

    if any(f.severity == SEVERITY_ERROR for f in findings) or (
        strict_mode and any(f.severity == SEVERITY_WARNING for f in findings)
    ):
        sys.exit(1)


@main.command("schema-index")
@click.argument("bundle_path")
@click.option("--check", "check_only", is_flag=True, help="Exit 1 if any variables/index.md is missing or stale")
@click.option("--stdout", "stdout_only", is_flag=True, help="Print rendered Markdown to stdout without writing")
@click.option("--json", "as_json", is_flag=True, help="Output sync summary as JSON")
def schema_index_cmd(bundle_path: str, check_only: bool, stdout_only: bool, as_json: bool) -> None:
    """Generate, check, or preview standard-agnostic Markdown schema tables in variables/index.md."""
    if not Path(bundle_path).is_dir():
        click.echo("error: schema-index requires a mutable bundle directory (archives are immutable)", err=True)
        sys.exit(2)

    try:
        res = sync_schema_indexes(bundle_path, check=check_only, stdout_only=stdout_only)
    except (ContractParseError, ValueError) as exc:
        click.echo(f"error: {exc}", err=True)
        sys.exit(1)

    if as_json:
        click.echo(json.dumps(res, indent=2))
    elif stdout_only:
        targets = res["targets"]
        multi = len(targets) > 1
        for idx, t in enumerate(targets):
            if idx > 0:
                click.echo("")
            if multi:
                click.echo(f"### {t['path']}\n")
            click.echo(t["markdown"], nl=False)
    else:
        for t in res["targets"]:
            click.echo(f"{t['status']}: {t['path']}")

    if check_only and res["stale"]:
        sys.exit(1)


@main.command("profile")
@click.argument("bundle_path")
@click.option("--concept", "concept_id", default="", help="Profile only a single concept_id")
@click.option("--now", "now_str", default="", help="Fixed UTC RFC3339 timestamp")
@click.option("--max-rows", default=DEFAULT_PROFILE_MAX_ROWS, type=int, help="Maximum CSV rows to stream")
@click.option("--max-bytes", default=DEFAULT_PROFILE_MAX_BYTES, type=int, help="Maximum bytes to stream")
@click.option("--strict", "strict_mode", is_flag=True, help="Fail if any local distribution is unsupported")
@click.option("--json", "as_json", is_flag=True, help="Output profile summary as JSON")
def profile_cmd(
    bundle_path: str,
    concept_id: str,
    now_str: str,
    max_rows: int,
    max_bytes: int,
    strict_mode: bool,
    as_json: bool,
) -> None:
    """Profile local distributions offline and write .odkn/drift/<concept_id>.json + _run.json."""
    if not Path(bundle_path).is_dir():
        click.echo("error: profile requires a mutable bundle directory (archives are immutable)", err=True)
        sys.exit(2)

    eval_now = _parse_rfc3339(now_str, "--now")
    try:
        res = profile_bundle_dir(
            bundle_path,
            concept_id=concept_id or None,
            now=eval_now,
            max_rows=max_rows,
            max_bytes=max_bytes,
            strict=strict_mode,
        )
    except (KeyError, ValueError, ContractParseError) as exc:
        click.echo(f"error: {exc}", err=True)
        sys.exit(1)

    if as_json:
        click.echo(json.dumps(res, indent=2))
    else:
        hb = res["run_heartbeat"]
        click.echo(
            f"profiled {len(res['profiled'])} concept(s), "
            f"skipped {len(res['skipped'])}, git_main_sha={hb['git_main_sha']}"
        )
