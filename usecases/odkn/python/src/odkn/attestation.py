"""Offline DSSE v1.0 Ed25519 signing, provider-based verification, snapshots, and manifests."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .models import (
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_CUSTODIAN,
    ATTESTATION_ROLE_OBSERVER,
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CLI_EXECUTOR_SIGNER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    SCHEMA_VERSION,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    AttributionResult,
    Finding,
    NodeProviderOverride,
    NodeTrustConfig,
    VerificationReport,
)
from .okf import (
    BundleFS,
    ConceptEntry,
    is_concept_frontmatter,
    is_reserved_nav_path,
    parse_document,
    parse_timestamp,
    resolve_bundle_path,
    walk_concepts,
)
from .providers import (
    DSSE_MEDIA_TYPE,
    LOCALPUBKEY_PROVIDER_ID,
    ProviderEvidence,
    ProviderRegistry,
    VerificationContext,
    VerificationProvider,
    dsse_pae,
)
from .schemas import load_def_validator

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
ODKN_PREDICATE_TYPE = "https://odkn.org/attestation/v0.3"
CONTROL_PLANE_MAX_BYTES = 4 << 20
DEFAULT_SNAPSHOT_TTL_DAYS = 30
_VALID_ATTESTATION_ROLES = {
    ATTESTATION_ROLE_CUSTODIAN,
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_OBSERVER,
}
_POISON_SUBCODES = {
    "SIG_MD_MISMATCH",
    "SIG_ASSET_MISMATCH",
    "SIG_ASSET_OMITTED",
    "SIG_DUPLICATE_ENVELOPE",
}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_rfc3339_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ed25519_key_id(private_key: Ed25519PrivateKey) -> str:
    """Derive canonical localpubkey key_id (`ed25519:<64-hex>`) from an Ed25519 private key."""
    pub_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return f"ed25519:{pub_raw.hex()}"


def load_node_trust_config(
    config_path: str | Path = "",
    *,
    allow_default_paths: bool = True,
) -> NodeTrustConfig:
    """Load and schema-validate NodeTrustConfig YAML (fail-closed on typos/unknown keys)."""
    path_str = str(config_path) if config_path else ""
    if not path_str:
        if not allow_default_paths:
            return NodeTrustConfig()
        default_path = Path.home() / ".config" / "odkn" / "trust_providers.yaml"
        if not default_path.is_file():
            return NodeTrustConfig()
        path_str = str(default_path)

    raw = Path(path_str).read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    if parsed is None:
        return NodeTrustConfig()
    if not isinstance(parsed, dict):
        raise ValueError(f"node trust config must be a YAML mapping: {path_str}")

    validator = load_def_validator("odkn-provider-cid", "nodeTrustConfig")
    errors = sorted(validator.iter_errors(parsed), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        loc = ".".join(str(p) for p in first.path) or "<root>"
        raise ValueError(f"invalid node trust config at {loc}: {first.message}")

    return NodeTrustConfig.from_dict(parsed)


def _make_dsse_entry(
    subjects: list[dict[str, Any]],
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    generation: int = 1,
    attestation_role: str = "",
    extra_predicate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ts = format_rfc3339_utc(now or datetime.now(UTC))
    predicate: dict[str, Any] = {
        "generation": generation,
        "provider_id": provider_id,
        "signed_at": ts,
        "supersedes_digest": None,
    }
    if attestation_role:
        predicate["attestation_role"] = attestation_role
    if extra_predicate:
        predicate.update(extra_predicate)
    stmt = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": ODKN_PREDICATE_TYPE,
        "predicate": predicate,
    }
    payload_bytes = json.dumps(stmt, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = private_key.sign(dsse_pae(IN_TOTO_PAYLOAD_TYPE, payload_bytes))
    return {
        "provider_id": provider_id,
        "mediaType": DSSE_MEDIA_TYPE,
        "envelope": {
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [
                {
                    "keyid": key_id,
                    "sig": base64.b64encode(sig).decode("ascii"),
                }
            ],
        },
    }


def _collect_local_asset_paths(c: ConceptEntry) -> list[str]:
    xodkn = c.doc.frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for sec in ("metadata", "contracts", "lineage", "relations", "distributions", "in_series"):
        raw = xodkn.get(sec)
        items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        for it in items:
            if isinstance(it, dict) and isinstance(it.get("path"), str) and it["path"]:
                try:
                    resolved = resolve_bundle_path(c.rel_path, it["path"])
                except ValueError:
                    continue
                if resolved not in seen:
                    seen.add(resolved)
                    out.append(resolved)
    return out


def _extract_bundle_id(index_raw: bytes) -> str:
    doc = parse_document(index_raw)
    xodkn = doc.frontmatter.get("x-odkn")
    if isinstance(xodkn, dict):
        for key in ("did", "base_uri"):
            val = xodkn.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def sign_concept_ed25519(
    bundle_root: str | Path,
    concept_rel_path: str,
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    *,
    attestation_role: str = "",
    expires_at: datetime | None = None,
    generation: int = 1,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    clean_rel = concept_rel_path.lstrip("/")
    raw_md = bfs.read_bytes(clean_rel)
    doc = parse_document(raw_md)
    cid = clean_rel.removesuffix(".md")
    entry = ConceptEntry(concept_id=cid, rel_path=clean_rel, raw=raw_md, doc=doc)

    subjects = [{"name": clean_rel, "digest": {"sha256": sha256_hex(raw_md)}}]
    for asset in _collect_local_asset_paths(entry):
        subjects.append({"name": asset, "digest": {"sha256": bfs.sha256_file(asset)}})

    extra: dict[str, Any] = {}
    if expires_at is not None:
        extra["expires_at"] = format_rfc3339_utc(expires_at)

    att_entry = _make_dsse_entry(
        subjects, private_key, key_id,
        provider_id=provider_id, now=now, generation=generation,
        attestation_role=attestation_role, extra_predicate=extra,
    )
    sig_path = root / ".odkn" / "attestations" / "concepts" / f"{cid}.sig.json"
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    container = {"schema_version": SCHEMA_VERSION, "concept_id": cid, "attestations": [att_entry]}
    sig_path.write_text(json.dumps(container, indent=2) + "\n", encoding="utf-8")
    return sig_path


def sign_artifact_ed25519(
    bundle_root: str | Path,
    concept_id: str,
    layer: str,  # "access" | "policy"
    private_key: Ed25519PrivateKey,
    key_id: str,
    attestation_role: str = ATTESTATION_ROLE_CURATOR,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    *,
    expires_at: datetime | None = None,
    generation: int = 1,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    rel = f".odkn/{layer}/{concept_id}.{layer}.json"
    raw = bfs.read_bytes(rel)
    subjects = [{"name": rel, "digest": {"sha256": sha256_hex(raw)}}]
    extra: dict[str, Any] = {}
    if expires_at is not None:
        extra["expires_at"] = format_rfc3339_utc(expires_at)
    att_entry = _make_dsse_entry(
        subjects, private_key, key_id,
        provider_id=provider_id, now=now, generation=generation,
        attestation_role=attestation_role, extra_predicate=extra,
    )
    sig_path = root / ".odkn" / "attestations" / layer / f"{concept_id}.{layer}.sig.json"
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    container = {"schema_version": SCHEMA_VERSION, "concept_id": concept_id, "attestations": [att_entry]}
    sig_path.write_text(json.dumps(container, indent=2) + "\n", encoding="utf-8")
    return sig_path


def sign_index_ed25519(
    bundle_root: str | Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    *,
    expires_at: datetime | None = None,
    generation: int = 1,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    raw = bfs.read_bytes("index.md")
    subjects = [{"name": "index.md", "digest": {"sha256": sha256_hex(raw)}}]
    extra: dict[str, Any] = {}
    if expires_at is not None:
        extra["expires_at"] = format_rfc3339_utc(expires_at)
    att_entry = _make_dsse_entry(
        subjects, private_key, key_id,
        provider_id=provider_id, now=now, generation=generation, extra_predicate=extra,
    )
    sig_path = root / ".odkn" / "attestations" / "index.sig.json"
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    container = {"schema_version": SCHEMA_VERSION, "kind": "index", "attestation": att_entry}
    sig_path.write_text(json.dumps(container, indent=2) + "\n", encoding="utf-8")
    return sig_path


def _snapshot_covered_paths(bundle: BundleFS) -> list[str]:
    paths: list[str] = []
    if bundle.exists("index.md"):
        paths.append("index.md")
    for prefix in (".odkn/access", ".odkn/policy", ".odkn/attestations"):
        for rel in bundle.list_files(prefix):
            if rel == ".odkn/attestations/snapshot.sig.json":
                continue
            paths.append(rel)
    return sorted(set(paths))


def sign_snapshot_ed25519(
    bundle_root: str | Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
    *,
    expires_at: datetime | None = None,
    generation: int = 1,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
) -> Path:
    """Sign .odkn/attestations/snapshot.sig.json covering index.md and all .odkn control-plane files."""
    if generation < 1:
        raise ValueError("snapshot generation must be >= 1")
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    if not bfs.exists("index.md"):
        raise ValueError("cannot sign snapshot without index.md")
    bundle_id = _extract_bundle_id(bfs.read_bytes("index.md"))
    if not bundle_id:
        raise ValueError("index.md must define x-odkn.did or x-odkn.base_uri for snapshot bundle_id")

    ts_now = (now or datetime.now(UTC)).astimezone(UTC)
    exp_dt = (expires_at or (ts_now + timedelta(days=DEFAULT_SNAPSHOT_TTL_DAYS))).astimezone(UTC)
    exp_str = format_rfc3339_utc(exp_dt)

    subjects = [
        {"name": rel, "digest": {"sha256": bfs.sha256_file(rel)}}
        for rel in _snapshot_covered_paths(bfs)
    ]
    att_entry = _make_dsse_entry(
        subjects, private_key, key_id,
        provider_id=provider_id, now=ts_now, generation=generation,
        extra_predicate={"bundle_id": bundle_id, "expires_at": exp_str},
    )
    sig_path = root / ".odkn" / "attestations" / "snapshot.sig.json"
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    container = {
        "schema_version": SCHEMA_VERSION,
        "kind": "snapshot",
        "expires_at": exp_str,
        "attestation": att_entry,
    }
    sig_path.write_text(json.dumps(container, indent=2) + "\n", encoding="utf-8")
    return sig_path


def sign_bundle_layers(
    bundle_root: str | Path,
    keys: Ed25519PrivateKey | Mapping[str, tuple[Ed25519PrivateKey, str]],
    *,
    key_id: str | None = None,
    generation: int = 1,
    expires_at: datetime | None = None,
    now: datetime | None = None,
    attestation_role: str = ATTESTATION_ROLE_CUSTODIAN,
) -> dict[str, Path]:
    """Orchestrate signing across concept, access, policy, index, and snapshot layers."""
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)

    def _get_key(role: str) -> tuple[Ed25519PrivateKey, str]:
        if isinstance(keys, Ed25519PrivateKey):
            return keys, (key_id or ed25519_key_id(keys))
        if role not in keys:
            raise ValueError(f"missing signing key for required role {role!r}")
        return keys[role]

    written: dict[str, Path] = {}
    concepts = walk_concepts(bfs)
    for c in concepts:
        c_key, c_kid = _get_key(ROLE_CONCEPT_SIGNER)
        p = sign_concept_ed25519(
            root, c.rel_path, c_key, c_kid,
            now=now, attestation_role=attestation_role, expires_at=expires_at, generation=generation,
        )
        written[f"concept:{c.concept_id}"] = p

        acc_rel = f".odkn/access/{c.concept_id}.access.json"
        if bfs.exists(acc_rel):
            req_role = ROLE_OPS_SIGNER
            try:
                acc_doc = json.loads(bfs.read_bytes(acc_rel).decode("utf-8"))
                if any(isinstance(r, dict) and r.get("access_kind") == "cli-sandbox" for r in (acc_doc.get("resources") or [])):
                    req_role = ROLE_CLI_EXECUTOR_SIGNER
            except Exception:
                pass
            a_key, a_kid = _get_key(req_role)
            written[f"access:{c.concept_id}"] = sign_artifact_ed25519(
                root, c.concept_id, "access", a_key, a_kid,
                attestation_role=attestation_role, now=now, expires_at=expires_at, generation=generation,
            )

        pol_rel = f".odkn/policy/{c.concept_id}.policy.json"
        if bfs.exists(pol_rel):
            p_key, p_kid = _get_key(ROLE_GOVERNANCE_SIGNER)
            written[f"policy:{c.concept_id}"] = sign_artifact_ed25519(
                root, c.concept_id, "policy", p_key, p_kid,
                attestation_role=attestation_role, now=now, expires_at=expires_at, generation=generation,
            )

    if bfs.exists("index.md"):
        m_key, m_kid = _get_key(ROLE_BUNDLE_MAINTAINER)
        written["index"] = sign_index_ed25519(root, m_key, m_kid, now=now, expires_at=expires_at, generation=generation)
        if _extract_bundle_id(bfs.read_bytes("index.md")):
            written["snapshot"] = sign_snapshot_ed25519(
                root, m_key, m_kid, expires_at=expires_at, generation=generation, now=now,
            )

    return written


def _extract_attestation_roles_from_sig(sig_bytes: bytes) -> list[str]:
    roles: set[str] = set()
    try:
        doc = json.loads(sig_bytes.decode("utf-8"))
        entries = doc.get("attestations") if isinstance(doc, dict) else []
        if not isinstance(entries, list):
            return []
        for entry in entries:
            env = entry.get("envelope") if isinstance(entry, dict) else None
            if not isinstance(env, dict):
                continue
            b64_payload = env.get("payload")
            if not isinstance(b64_payload, str):
                continue
            stmt = json.loads(base64.b64decode(b64_payload).decode("utf-8"))
            pred = stmt.get("predicate") if isinstance(stmt, dict) else None
            if isinstance(pred, dict):
                role = pred.get("attestation_role")
                if isinstance(role, str) and role in _VALID_ATTESTATION_ROLES:
                    roles.add(role)
    except Exception:
        return []
    return sorted(roles)


def generate_manifest(bundle: BundleFS, now: datetime | None = None) -> bytes:
    """Generate .odkn/manifest.json conforming strictly to odkn-manifest.schema.json."""
    ts = format_rfc3339_utc(now or datetime.now(UTC))
    concepts = walk_concepts(bundle)
    entries: list[dict[str, Any]] = []
    for c in concepts:
        cid = c.concept_id
        acc_rel = f".odkn/access/{cid}.access.json"
        pol_rel = f".odkn/policy/{cid}.policy.json"

        access_ref = (
            {"path": acc_rel, "sha256": bundle.sha256_file(acc_rel)}
            if bundle.exists(acc_rel)
            else None
        )
        policy_ref = (
            {"path": pol_rel, "sha256": bundle.sha256_file(pol_rel)}
            if bundle.exists(pol_rel)
            else None
        )

        attestations: list[dict[str, Any]] = []
        for kind, sig_rel in (
            ("concept", f".odkn/attestations/concepts/{cid}.sig.json"),
            ("access", f".odkn/attestations/access/{cid}.access.sig.json"),
            ("policy", f".odkn/attestations/policy/{cid}.policy.sig.json"),
        ):
            if bundle.exists(sig_rel):
                sig_raw = bundle.read_bytes(sig_rel)
                attestations.append({
                    "kind": kind,
                    "path": sig_rel,
                    "sha256": sha256_hex(sig_raw),
                    "attestation_roles": _extract_attestation_roles_from_sig(sig_raw),
                })

        entries.append({
            "concept_id": cid,
            "access": access_ref,
            "policy": policy_ref,
            "attestations": attestations,
        })

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "concepts": entries,
    }
    return (json.dumps(manifest, indent=2) + "\n").encode("utf-8")


@dataclass
class VerifyOptions:
    node_config: NodeTrustConfig = field(default_factory=NodeTrustConfig)
    require_signed: bool = False
    min_trust: str = "discovery"
    now: datetime | None = None
    providers: ProviderRegistry | Mapping[str, VerificationProvider] | None = None
    state_dir: Path | None = None


@dataclass
class BundleVerifyResult:
    reports: dict[str, VerificationReport] = field(default_factory=dict)
    access_reports: dict[str, VerificationReport] = field(default_factory=dict)
    policy_reports: dict[str, VerificationReport] = field(default_factory=dict)
    degraded_layers: dict[str, dict[str, str]] = field(default_factory=dict)
    bundle_findings: list[Finding] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    concepts: dict[str, ConceptEntry] = field(default_factory=dict)
    file_bytes: dict[str, bytes] = field(default_factory=dict)
    snapshot_valid_end: datetime | None = None
    snapshot_invalid: bool = False


def _ensure_registry(providers: ProviderRegistry | Mapping[str, VerificationProvider] | None) -> ProviderRegistry:
    if isinstance(providers, ProviderRegistry):
        return providers
    return ProviderRegistry(providers=providers)


def _match_custodian_subject(custodians: dict[str, str], concept_id: str) -> str | None:
    if not custodians or not concept_id:
        return None
    if concept_id in custodians:
        return custodians[concept_id]
    # Longest prefix match (e.g. "movilidad/" matches "movilidad/rutas").
    best_prefix = ""
    best_subject: str | None = None
    for pattern, subj in custodians.items():
        if pattern.endswith("/") and concept_id.startswith(pattern) and len(pattern) > len(best_prefix):
            best_prefix = pattern
            best_subject = subj
    return best_subject


def _evaluate_entry_with_provider(
    entry: dict[str, Any],
    *,
    registry: ProviderRegistry,
    node_cfg: NodeTrustConfig,
    bundle: BundleFS,
    now: datetime,
    required_role: str = "",
    concept_id: str = "",
    min_trust: str = "discovery",
    require_signed: bool = False,
) -> list[tuple[dict[str, Any] | None, AttributionResult | None, str, str, str]]:
    """Run provider.verify() fail-closed and apply centralized node-authority checks.

    Returns list of (statement, attribution, diag_code, subcode, message).
    """
    prov_id = str(entry.get("provider_id") or LOCALPUBKEY_PROVIDER_ID)
    prov_override = node_cfg.providers.get(prov_id) or NodeProviderOverride()

    try:
        provider = registry.resolve(prov_id, node_cfg)
    except ValueError as exc:
        return [(None, None, "ODKN-E007", "PROVIDER_COLLISION", str(exc))]
    except Exception as exc:
        return [(None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", f"provider resolution failed: {exc}")]

    if provider is None:
        return [(None, None, "ODKN-E007", "SIGNER_UNAUTHORIZED", f"provider {prov_id!r} is disabled or unavailable")]

    if not provider.can_verify(entry):
        return [(None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", f"provider {prov_id!r} cannot verify entry")]

    ctx = VerificationContext(
        node_config=node_cfg,
        provider_config=prov_override,
        config=MappingProxyType(dict(prov_override.config)),
        now=now,
        bundle=bundle,
    )

    try:
        evidences = provider.verify(entry, ctx)
    except Exception as exc:
        return [(None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", f"provider {prov_id!r} raised exception: {exc}")]

    if not isinstance(evidences, list) or not evidences:
        return [(None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", f"provider {prov_id!r} returned no evidence")]

    results: list[tuple[dict[str, Any] | None, AttributionResult | None, str, str, str]] = []
    strict_expiry = require_signed or min_trust in ("production", "regulated")

    for ev in evidences:
        if not isinstance(ev, ProviderEvidence):
            results.append((None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", "provider returned invalid evidence object"))
            continue

        if ev.valid_until is not None and ev.valid_until.tzinfo is None:
            results.append((ev.statement, None, "ODKN-E007", "SIG_INVALID_CRYPTO", "provider returned timezone-naive valid_until"))
            continue

        if ev.raw_status != "valid":
            sub = ev.error_subcode or ("SIG_REVOKED_OR_SUSPENDED" if ev.raw_status == "revoked" else "SIG_INVALID_CRYPTO")
            msg = ev.error_message or f"provider reported status {ev.raw_status!r}"
            results.append((ev.statement, None, "ODKN-E007", sub, msg))
            continue

        stmt = ev.statement
        subject_id = ev.subject_id or ""
        if not isinstance(stmt, dict) or not subject_id:
            results.append((None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", "missing statement or subject_id in provider evidence"))
            continue

        if subject_id in prov_override.revoked:
            results.append((stmt, None, "ODKN-E007", "SIG_REVOKED_OR_SUSPENDED", f"subject {subject_id!r} is revoked"))
            continue

        predicate = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
        pred_exp = parse_timestamp(predicate.get("expires_at"))
        eff_exp = ev.valid_until
        if pred_exp is not None and (eff_exp is None or pred_exp < eff_exp):
            eff_exp = pred_exp

        if eff_exp is not None and now >= eff_exp:
            code = "ODKN-E007" if strict_expiry else "ODKN-W008"
            results.append((stmt, None, code, "SIG_EXPIRED", f"signature expired at {format_rfc3339_utc(eff_exp)}"))
            continue

        # Authority inversion: trusted_by_node and entity_type come exclusively from NodeTrustConfig.
        if prov_id == LOCALPUBKEY_PROVIDER_ID:
            trusted = bool(prov_override.enabled and subject_id in prov_override.public_keys)
        else:
            trusted = bool(
                prov_override.enabled
                and (subject_id in prov_override.allowed_subjects or prov_override.trust_provider_verified)
            )

        roles = list(prov_override.roles) if prov_override.enabled else []
        if trusted and required_role and required_role not in roles:
            results.append((stmt, None, "ODKN-E007", "SIGNER_UNAUTHORIZED", f"signer lacks required role {required_role!r}"))
            continue

        if concept_id and predicate.get("attestation_role") == ATTESTATION_ROLE_CUSTODIAN:
            expected_custodian = _match_custodian_subject(node_cfg.custodians, concept_id)
            if expected_custodian is not None and subject_id != expected_custodian:
                results.append((
                    stmt, None, "ODKN-E007", "AUTHORITY_CLAIM_UNAUTHORIZED",
                    f"signer {subject_id!r} is not authorized custodian for {concept_id!r}",
                ))
                continue

        attr = AttributionResult(
            provider_id=prov_id,
            subject_id=subject_id,
            entity_type=prov_override.entity_type if prov_override.enabled else "individual",
            status="valid",
            trusted_by_node=trusted,
            roles=roles,
            valid_until=format_rfc3339_utc(eff_exp) if eff_exp is not None else None,
        )
        results.append((stmt, attr, "", "", ""))

    return results


def _compute_trust_tier(fm: dict[str, Any], now: datetime) -> tuple[str, bool]:
    is_stale = False
    stale_dt = parse_timestamp(fm.get("stale_after"))
    if stale_dt is not None and now >= stale_dt:
        is_stale = True

    verified = fm.get("verified")
    if isinstance(verified, list) and verified:
        for item in verified:
            if isinstance(item, dict) and str(item.get("by") or "").startswith("human:"):
                return "human-reviewed", is_stale
        return "machine-confirmed", is_stale
    return "unverified", is_stale


def _crypto_tier_from_attrs(attrs: list[AttributionResult]) -> str:
    trusted = [a for a in attrs if a.trusted_by_node and a.status == "valid"]
    if any(a.entity_type == "institution" for a in trusted):
        return "institution-signed"
    if any(a.entity_type == "individual" for a in trusted):
        return "human-signed"
    if any(a.entity_type == "automation" for a in trusted):
        return "automation-signed"
    return "unsigned"


def _read_control_plane(bundle: BundleFS, rel_path: str, res: BundleVerifyResult) -> bytes | None:
    """Read a control-plane file once, enforcing the 4 MiB ceiling and caching bytes in res.file_bytes."""
    raw = bundle.read_bytes(rel_path)
    if len(raw) > CONTROL_PLANE_MAX_BYTES:
        res.bundle_findings.append(Finding(
            code="ODKN-E007",
            subcode="CONTROL_PLANE_TOO_LARGE",
            severity=SEVERITY_ERROR,
            path=rel_path,
            message=f"control-plane file exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
        ))
        return None
    res.file_bytes[rel_path] = raw
    return raw


def _state_key_hash(signer_subject_id: str, bundle_id: str) -> str:
    return hashlib.sha256(f"{signer_subject_id}|{bundle_id}".encode()).hexdigest()


def _has_prior_snapshot_state(state_dir: Path | None, signer_subject_id: str, bundle_id: str) -> bool:
    if state_dir is None or not signer_subject_id or not bundle_id:
        return False
    return (state_dir / f"{_state_key_hash(signer_subject_id, bundle_id)}.json").is_file()


def _check_and_update_snapshot_state(
    state_dir: Path,
    signer_subject_id: str,
    bundle_id: str,
    generation: int,
    snapshot_sha256: str,
    now: datetime,
) -> tuple[bool, str]:
    """Atomically verify and persist monotonic snapshot generation under fcntl.flock."""
    state_dir.mkdir(parents=True, exist_ok=True)
    key_hash = _state_key_hash(signer_subject_id, bundle_id)
    state_path = state_dir / f"{key_hash}.json"
    lock_path = state_dir / f"{key_hash}.lock"

    with lock_path.open("a+b") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            if state_path.is_file():
                prev = json.loads(state_path.read_text(encoding="utf-8"))
                prev_gen = int(prev.get("generation", 0))
                prev_sha = str(prev.get("snapshot_sha256") or "")
                if generation < prev_gen:
                    return False, f"snapshot rollback detected: generation {generation} < {prev_gen}"
                if generation == prev_gen and prev_sha and prev_sha != snapshot_sha256:
                    return False, f"snapshot equivocation detected at generation {generation}"

            payload = {
                "bundle_id": bundle_id,
                "signer_subject_id": signer_subject_id,
                "generation": generation,
                "snapshot_sha256": snapshot_sha256,
                "updated_at": format_rfc3339_utc(now),
            }
            fd, tmp_name = tempfile.mkstemp(dir=str(state_dir), prefix=f".{key_hash}.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as tmp_fh:
                    json.dump(payload, tmp_fh, indent=2)
                    tmp_fh.write("\n")
                    tmp_fh.flush()
                    os.fsync(tmp_fh.fileno())
                os.replace(tmp_name, state_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            return True, ""
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _verify_snapshot(
    bundle: BundleFS,
    opts: VerifyOptions,
    registry: ProviderRegistry,
    now: datetime,
    res: BundleVerifyResult,
    *,
    bundle_id: str,
    index_signer_subject_id: str,
) -> None:
    snap_rel = ".odkn/attestations/snapshot.sig.json"
    strict_mode = opts.require_signed or opts.min_trust in ("production", "regulated")
    prior_exists = _has_prior_snapshot_state(opts.state_dir, index_signer_subject_id, bundle_id)

    if not bundle.exists(snap_rel):
        if (bundle.is_immutable and strict_mode) or prior_exists:
            res.snapshot_invalid = True
            res.bundle_findings.append(Finding(
                code="ODKN-E007",
                subcode="SIG_ROLLBACK_DETECTED" if prior_exists else "SNAPSHOT_MISSING",
                severity=SEVERITY_ERROR,
                path=snap_rel,
                message="missing required snapshot.sig.json",
            ))
        return

    snap_raw = _read_control_plane(bundle, snap_rel, res)
    if snap_raw is None:
        res.snapshot_invalid = True
        return
    snap_sha = sha256_hex(snap_raw)

    try:
        snap_doc = json.loads(snap_raw.decode("utf-8"))
        if not isinstance(snap_doc, dict) or snap_doc.get("kind") != "snapshot":
            raise ValueError("snapshot.sig.json missing kind='snapshot'")
        outer_exp_str = snap_doc.get("expires_at")
        outer_exp = parse_timestamp(outer_exp_str)
        if outer_exp is None:
            raise ValueError("snapshot.sig.json missing valid RFC 3339 expires_at")

        evals = _evaluate_entry_with_provider(
            snap_doc.get("attestation") or {},
            registry=registry,
            node_cfg=opts.node_config,
            bundle=bundle,
            now=now,
            required_role=ROLE_BUNDLE_MAINTAINER,
            min_trust=opts.min_trust,
            require_signed=opts.require_signed,
        )
        valid_pairs: list[tuple[dict[str, Any], AttributionResult]] = []
        for stmt, attr, diag_code, subcode, msg in evals:
            if subcode == "SIG_EXPIRED":
                res.snapshot_invalid = strict_mode
                res.bundle_findings.append(Finding(
                    code="ODKN-E007" if strict_mode else "ODKN-W008",
                    subcode="SNAPSHOT_EXPIRED",
                    severity=SEVERITY_ERROR if strict_mode else SEVERITY_WARNING,
                    path=snap_rel,
                    message=msg,
                ))
                return
            if diag_code:
                res.snapshot_invalid = True
                res.bundle_findings.append(Finding(
                    code=diag_code, subcode=subcode, severity=SEVERITY_ERROR,
                    path=snap_rel, message=msg,
                ))
                return
            assert stmt is not None and attr is not None
            valid_pairs.append((stmt, attr))

        if not valid_pairs:
            res.snapshot_invalid = True
            return

        stmt, attr = valid_pairs[0]
        if not attr.trusted_by_node and opts.min_trust != "discovery":
            res.snapshot_invalid = True
            res.bundle_findings.append(Finding(
                code="ODKN-E007", subcode="SIGNER_UNAUTHORIZED", severity=SEVERITY_ERROR,
                path=snap_rel, message="snapshot.sig.json signer is not trusted by node",
            ))
            return

        pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
        pred_exp = parse_timestamp(pred.get("expires_at"))
        if pred_exp is None or pred_exp != outer_exp:
            res.snapshot_invalid = True
            res.bundle_findings.append(Finding(
                code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
                path=snap_rel, message="snapshot outer expires_at does not match signed predicate.expires_at",
            ))
            return

        if now >= outer_exp:
            res.snapshot_invalid = strict_mode
            res.bundle_findings.append(Finding(
                code="ODKN-E007" if strict_mode else "ODKN-W008",
                subcode="SNAPSHOT_EXPIRED",
                severity=SEVERITY_ERROR if strict_mode else SEVERITY_WARNING,
                path=snap_rel,
                message=f"snapshot expired at {format_rfc3339_utc(outer_exp)}",
            ))
            return

        pred_bundle_id = str(pred.get("bundle_id") or "")
        if not pred_bundle_id or (bundle_id and pred_bundle_id != bundle_id):
            res.snapshot_invalid = True
            res.bundle_findings.append(Finding(
                code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
                path=snap_rel, message="snapshot predicate.bundle_id mismatch against index.md",
            ))
            return

        generation = pred.get("generation")
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
            res.snapshot_invalid = True
            res.bundle_findings.append(Finding(
                code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
                path=snap_rel, message="snapshot predicate.generation must be integer >= 1",
            ))
            return

        # Anti-policy-stripping: exact set equality on covered paths and digests.
        subj_map = {
            str(s.get("name") or ""): str((s.get("digest") or {}).get("sha256") or "").lower()
            for s in (stmt.get("subject") or [])
            if isinstance(s, dict)
        }
        actual_paths = set(_snapshot_covered_paths(bundle))
        signed_paths = set(subj_map.keys())
        if actual_paths != signed_paths:
            res.snapshot_invalid = True
            missing = sorted(signed_paths - actual_paths)
            extra = sorted(actual_paths - signed_paths)
            res.bundle_findings.append(Finding(
                code="ODKN-E007", subcode="SIG_ASSET_OMITTED", severity=SEVERITY_ERROR,
                path=snap_rel,
                message=f"snapshot subject set mismatch (missing={missing}, extra={extra})",
            ))
            return

        for rel in sorted(actual_paths):
            actual_h = res.file_hashes.get(rel) or bundle.sha256_file(rel)
            res.file_hashes[rel] = actual_h
            if subj_map.get(rel) != actual_h.lower():
                res.snapshot_invalid = True
                res.bundle_findings.append(Finding(
                    code="ODKN-E007", subcode="SIG_ASSET_MISMATCH", severity=SEVERITY_ERROR,
                    path=rel, message=f"snapshot sha256 mismatch for {rel}",
                ))
                return

        if opts.state_dir is not None:
            anchor_signer = index_signer_subject_id or attr.subject_id
            ok_state, err_msg = _check_and_update_snapshot_state(
                opts.state_dir, anchor_signer, pred_bundle_id, generation, snap_sha, now,
            )
            if not ok_state:
                res.snapshot_invalid = True
                res.bundle_findings.append(Finding(
                    code="ODKN-E007", subcode="SIG_ROLLBACK_DETECTED", severity=SEVERITY_ERROR,
                    path=snap_rel, message=err_msg,
                ))
                return

        res.snapshot_valid_end = outer_exp
    except Exception as exc:
        res.snapshot_invalid = True
        res.bundle_findings.append(Finding(
            code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
            path=snap_rel, message=f"invalid snapshot.sig.json: {exc}",
        ))


def verify_bundle_fs(bundle: BundleFS, opts: VerifyOptions | None = None) -> BundleVerifyResult:
    """Verify all concept, index, snapshot, access, and policy attestations offline in a single read pass."""
    opts = opts or VerifyOptions()
    now = (opts.now or datetime.now(UTC)).astimezone(UTC)
    registry = _ensure_registry(opts.providers)
    res = BundleVerifyResult()

    bundle_id = ""
    index_signer_subject_id = ""

    # 1. Verify root index.sig.json if present.
    if bundle.exists("index.md"):
        idx_raw = _read_control_plane(bundle, "index.md", res)
        if idx_raw is not None:
            idx_hash = sha256_hex(idx_raw)
            res.file_hashes["index.md"] = idx_hash
            try:
                bundle_id = _extract_bundle_id(idx_raw)
            except Exception:
                bundle_id = ""

            idx_sig_rel = ".odkn/attestations/index.sig.json"
            if bundle.exists(idx_sig_rel):
                idx_sig_raw = _read_control_plane(bundle, idx_sig_rel, res)
                if idx_sig_raw is not None:
                    res.file_hashes[idx_sig_rel] = sha256_hex(idx_sig_raw)
                    try:
                        idx_sig = json.loads(idx_sig_raw.decode("utf-8"))
                        # Accept legacy index.sig.json without kind="index" during 0.3.0 transition.
                        kind = idx_sig.get("kind")
                        if kind is not None and kind != "index":
                            raise ValueError(f"unexpected index.sig.json kind {kind!r}")
                        evals = _evaluate_entry_with_provider(
                            idx_sig.get("attestation") or {},
                            registry=registry,
                            node_cfg=opts.node_config,
                            bundle=bundle,
                            now=now,
                            required_role=ROLE_BUNDLE_MAINTAINER,
                            min_trust=opts.min_trust,
                            require_signed=opts.require_signed,
                        )
                        for stmt, attr, diag_code, subcode, msg in evals:
                            if diag_code:
                                res.bundle_findings.append(Finding(
                                    code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                                    path="index.md", message=msg,
                                ))
                                continue
                            assert stmt is not None and attr is not None
                            subj_map = {
                                s.get("name"): (s.get("digest") or {}).get("sha256", "")
                                for s in (stmt.get("subject") or [])
                            }
                            if subj_map.get("index.md", "").lower() != idx_hash.lower():
                                res.bundle_findings.append(Finding(
                                    code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                                    path="index.md", message="index.md sha256 mismatch against index.sig.json",
                                ))
                            elif not attr.trusted_by_node and opts.min_trust != "discovery":
                                res.bundle_findings.append(Finding(
                                    code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                                    path="index.md", message="index.sig.json signer is not trusted by node",
                                ))
                            else:
                                index_signer_subject_id = attr.subject_id
                    except Exception as exc:
                        res.bundle_findings.append(Finding(
                            code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                            path=idx_sig_rel, message=f"invalid index.sig.json: {exc}",
                        ))

    # 2. Verify concepts and Layer 2/3 descriptors in single read pass.
    for rel in bundle.list_files():
        if not rel.endswith(".md"):
            continue
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts):
            continue
        if is_reserved_nav_path(rel):
            continue

        raw_md = _read_control_plane(bundle, rel, res)
        if raw_md is None:
            continue
        try:
            doc = parse_document(raw_md)
        except Exception:
            continue
        if not is_concept_frontmatter(doc.frontmatter):
            continue
        cid = rel[:-3]
        c = ConceptEntry(concept_id=cid, rel_path=rel, raw=raw_md, doc=doc)
        res.concepts[cid] = c

        md_hash = sha256_hex(raw_md)
        res.file_hashes[c.rel_path] = md_hash
        asset_hashes: dict[str, str] = {}
        for asset in _collect_local_asset_paths(c):
            if bundle.exists(asset):
                h = bundle.sha256_file(asset)
                asset_hashes[asset] = h
                res.file_hashes[asset] = h

        trust_tier, is_stale = _compute_trust_tier(c.doc.frontmatter, now)
        rep = VerificationReport(concept_id=c.concept_id, trust_tier=trust_tier, is_stale=is_stale)

        sig_rel = f".odkn/attestations/concepts/{c.concept_id}.sig.json"
        if bundle.exists(sig_rel):
            sig_raw = _read_control_plane(bundle, sig_rel, res)
            if sig_raw is not None:
                res.file_hashes[sig_rel] = sha256_hex(sig_raw)
                try:
                    sig_doc = json.loads(sig_raw.decode("utf-8"))
                    seen_signers: set[tuple[str, str]] = set()
                    for att_entry in sig_doc.get("attestations") or []:
                        evals = _evaluate_entry_with_provider(
                            att_entry,
                            registry=registry,
                            node_cfg=opts.node_config,
                            bundle=bundle,
                            now=now,
                            required_role=ROLE_CONCEPT_SIGNER,
                            concept_id=c.concept_id,
                            min_trust=opts.min_trust,
                            require_signed=opts.require_signed,
                        )
                        for stmt, attr, diag_code, subcode, msg in evals:
                            if diag_code:
                                sev = SEVERITY_WARNING if diag_code.startswith("ODKN-W") else SEVERITY_ERROR
                                rep.diagnostics.append(Finding(
                                    code=diag_code, subcode=subcode, severity=sev,
                                    concept_id=c.concept_id, path=c.rel_path, message=msg,
                                ))
                                continue
                            assert stmt is not None and attr is not None
                            signer_key = (attr.provider_id, attr.subject_id)
                            if signer_key in seen_signers:
                                rep.diagnostics.append(Finding(
                                    code="ODKN-E007", subcode="SIG_DUPLICATE_ENVELOPE", severity=SEVERITY_ERROR,
                                    concept_id=c.concept_id, path=sig_rel,
                                    message=f"duplicate attestation signature from {signer_key[0]}:{signer_key[1]}",
                                ))
                                continue
                            seen_signers.add(signer_key)

                            subj_map = {
                                s.get("name"): (s.get("digest") or {}).get("sha256", "")
                                for s in (stmt.get("subject") or [])
                            }
                            if subj_map.get(c.rel_path, "").lower() != md_hash.lower():
                                rep.diagnostics.append(Finding(
                                    code="ODKN-E007", subcode="SIG_MD_MISMATCH", severity=SEVERITY_ERROR,
                                    concept_id=c.concept_id, path=c.rel_path,
                                    message=f"sha256 mismatch for {c.rel_path}",
                                ))
                                continue
                            asset_ok = True
                            for asset_path, actual_h in asset_hashes.items():
                                decl_h = subj_map.get(asset_path)
                                if decl_h is None:
                                    rep.diagnostics.append(Finding(
                                        code="ODKN-E007", subcode="SIG_ASSET_OMITTED", severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id, path=asset_path,
                                        message=f"local asset {asset_path} omitted from signature",
                                    ))
                                    asset_ok = False
                                elif decl_h.lower() != actual_h.lower():
                                    rep.diagnostics.append(Finding(
                                        code="ODKN-E007", subcode="SIG_ASSET_MISMATCH", severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id, path=asset_path,
                                        message=f"local asset {asset_path} sha256 mismatch",
                                    ))
                                    asset_ok = False
                            if not asset_ok:
                                continue
                            if not attr.trusted_by_node:
                                sev = SEVERITY_WARNING if opts.min_trust == "discovery" else SEVERITY_ERROR
                                code = "ODKN-W010" if opts.min_trust == "discovery" else "ODKN-E007"
                                rep.diagnostics.append(Finding(
                                    code=code, subcode="SIGNER_UNAUTHORIZED", severity=sev,
                                    concept_id=c.concept_id, path=c.rel_path,
                                    message=f"signer {attr.subject_id} not in node trust_providers.yaml",
                                ))
                            rep.verified_attributions.append(attr)
                except Exception as exc:
                    rep.diagnostics.append(Finding(
                        code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
                        concept_id=c.concept_id, path=sig_rel, message=f"invalid attestation JSON: {exc}",
                    ))
        elif opts.require_signed:
            rep.diagnostics.append(Finding(
                code="ODKN-E008", subcode="ATTESTATION_MISSING_STRICT", severity=SEVERITY_ERROR,
                concept_id=c.concept_id, path=c.rel_path, message="missing concept attestation in strict mode",
            ))

        has_e007 = any(d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR for d in rep.diagnostics)
        poisoned = any(d.subcode in _POISON_SUBCODES for d in rep.diagnostics)
        rep.crypto_tier = _crypto_tier_from_attrs(rep.verified_attributions)
        rep.crypto_verified = (rep.crypto_tier != "unsigned") and not has_e007 and not poisoned
        res.reports[c.concept_id] = rep

        # Layer 2 (access) and Layer 3 (policy) independent DSSE envelopes.
        for layer, req_role, target_map in (
            ("access", ROLE_OPS_SIGNER, res.access_reports),
            ("policy", ROLE_GOVERNANCE_SIGNER, res.policy_reports),
        ):
            art_rel = f".odkn/{layer}/{c.concept_id}.{layer}.json"
            if not bundle.exists(art_rel):
                continue
            art_raw = _read_control_plane(bundle, art_rel, res)
            if art_raw is None:
                continue
            art_hash = sha256_hex(art_raw)
            res.file_hashes[art_rel] = art_hash
            lrep = VerificationReport(concept_id=c.concept_id)

            layer_sig_rel = f".odkn/attestations/{layer}/{c.concept_id}.{layer}.sig.json"
            if bundle.exists(layer_sig_rel):
                lsig_raw = _read_control_plane(bundle, layer_sig_rel, res)
                if lsig_raw is not None:
                    res.file_hashes[layer_sig_rel] = sha256_hex(lsig_raw)
                    effective_role = req_role
                    if layer == "access":
                        try:
                            acc_json = json.loads(art_raw.decode("utf-8"))
                            if any(
                                isinstance(r, dict) and r.get("access_kind") == "cli-sandbox"
                                for r in (acc_json.get("resources") or [])
                            ):
                                effective_role = ROLE_CLI_EXECUTOR_SIGNER
                        except Exception:
                            pass
                    try:
                        lsig = json.loads(lsig_raw.decode("utf-8"))
                        seen_layer_signers: set[tuple[str, str]] = set()
                        for att_entry in lsig.get("attestations") or []:
                            evals = _evaluate_entry_with_provider(
                                att_entry,
                                registry=registry,
                                node_cfg=opts.node_config,
                                bundle=bundle,
                                now=now,
                                required_role=effective_role,
                                concept_id=c.concept_id,
                                min_trust=opts.min_trust,
                                require_signed=opts.require_signed,
                            )
                            for stmt, attr, diag_code, subcode, msg in evals:
                                if diag_code:
                                    sev = SEVERITY_WARNING if diag_code.startswith("ODKN-W") else SEVERITY_ERROR
                                    lrep.diagnostics.append(Finding(
                                        code=diag_code, subcode=subcode, severity=sev,
                                        concept_id=c.concept_id, path=art_rel, message=msg,
                                    ))
                                    continue
                                assert stmt is not None and attr is not None
                                skey = (attr.provider_id, attr.subject_id)
                                if skey in seen_layer_signers:
                                    lrep.diagnostics.append(Finding(
                                        code="ODKN-E007", subcode="SIG_DUPLICATE_ENVELOPE", severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id, path=layer_sig_rel,
                                        message=f"duplicate layer signature from {skey[0]}:{skey[1]}",
                                    ))
                                    continue
                                seen_layer_signers.add(skey)
                                subj_map = {
                                    s.get("name"): (s.get("digest") or {}).get("sha256", "")
                                    for s in (stmt.get("subject") or [])
                                }
                                if subj_map.get(art_rel, "").lower() != art_hash.lower():
                                    lrep.diagnostics.append(Finding(
                                        code="ODKN-E007", subcode="SIG_ASSET_MISMATCH", severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id, path=art_rel,
                                        message=f"sha256 mismatch for {art_rel}",
                                    ))
                                    continue
                                if not attr.trusted_by_node:
                                    sev = SEVERITY_WARNING if opts.min_trust == "discovery" else SEVERITY_ERROR
                                    code = "ODKN-W010" if opts.min_trust == "discovery" else "ODKN-E007"
                                    lrep.diagnostics.append(Finding(
                                        code=code, subcode="SIGNER_UNAUTHORIZED", severity=sev,
                                        concept_id=c.concept_id, path=art_rel,
                                        message=f"layer signer {attr.subject_id} not trusted by node",
                                    ))
                                lrep.verified_attributions.append(attr)
                    except Exception as exc:
                        lrep.diagnostics.append(Finding(
                            code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
                            concept_id=c.concept_id, path=layer_sig_rel, message=str(exc),
                        ))
            l_e007 = any(d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR for d in lrep.diagnostics)
            l_poison = any(d.subcode in _POISON_SUBCODES for d in lrep.diagnostics)
            lrep.crypto_tier = _crypto_tier_from_attrs(lrep.verified_attributions)
            lrep.crypto_verified = (lrep.crypto_tier != "unsigned") and not l_e007 and not l_poison
            if l_e007 or l_poison:
                res.degraded_layers.setdefault(c.concept_id, {})[layer] = "ODKN-E007"
            target_map[c.concept_id] = lrep

    # 3. Verify snapshot.sig.json anti-rollback & anti-policy-stripping.
    _verify_snapshot(
        bundle, opts, registry, now, res,
        bundle_id=bundle_id,
        index_signer_subject_id=index_signer_subject_id,
    )

    return res
