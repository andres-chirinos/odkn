"""Offline DSSE v1.0 Ed25519 signing and verification for ODKN v0.3 bundles."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .models import (
    ATTESTATION_ROLE_CURATOR,
    ROLE_CLI_EXECUTOR_SIGNER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    SCHEMA_VERSION,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    AttributionResult,
    Finding,
    NodeTrustConfig,
    VerificationReport,
)
from .okf import (
    BundleFS,
    ConceptEntry,
    parse_document,
    parse_timestamp,
    resolve_bundle_path,
    walk_concepts,
)

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_MEDIA_TYPE = "application/vnd.dsse.envelope.v1+json"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
ODKN_PREDICATE_TYPE = "https://odkn.org/attestation/v0.3"


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSE v1.0 Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return f"DSSEv1 {len(pt_bytes)} {payload_type} {len(payload)} ".encode() + payload


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_node_trust_config(config_path: str = "") -> NodeTrustConfig:
    if not config_path:
        default_path = Path.home() / ".config" / "odkn" / "trust_providers.yaml"
        if not default_path.is_file():
            return NodeTrustConfig()
        config_path = str(default_path)
    raw = Path(config_path).read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    return NodeTrustConfig.from_dict(parsed if isinstance(parsed, dict) else {})


def _make_dsse_entry(
    subjects: list[dict[str, Any]],
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = "localpubkey",
    now: datetime | None = None,
    generation: int = 1,
    attestation_role: str = "",
) -> dict[str, Any]:
    ts = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    predicate: dict[str, Any] = {
        "generation": generation,
        "provider_id": provider_id,
        "signed_at": ts,
        "supersedes_digest": None,
    }
    if attestation_role:
        predicate["attestation_role"] = attestation_role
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


def sign_concept_ed25519(
    bundle_root: str | Path,
    concept_rel_path: str,
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = "localpubkey",
    now: datetime | None = None,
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
        subjects.append({"name": asset, "digest": {"sha256": sha256_hex(bfs.read_bytes(asset))}})

    att_entry = _make_dsse_entry(subjects, private_key, key_id, provider_id=provider_id, now=now)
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
    provider_id: str = "localpubkey",
    now: datetime | None = None,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    rel = f".odkn/{layer}/{concept_id}.{layer}.json"
    raw = bfs.read_bytes(rel)
    subjects = [{"name": rel, "digest": {"sha256": sha256_hex(raw)}}]
    att_entry = _make_dsse_entry(
        subjects, private_key, key_id, provider_id=provider_id, now=now, attestation_role=attestation_role,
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
    provider_id: str = "localpubkey",
    now: datetime | None = None,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    raw = bfs.read_bytes("index.md")
    subjects = [{"name": "index.md", "digest": {"sha256": sha256_hex(raw)}}]
    att_entry = _make_dsse_entry(subjects, private_key, key_id, provider_id=provider_id, now=now)
    sig_path = root / ".odkn" / "attestations" / "index.sig.json"
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    container = {"schema_version": SCHEMA_VERSION, "attestation": att_entry}
    sig_path.write_text(json.dumps(container, indent=2) + "\n", encoding="utf-8")
    return sig_path


def generate_manifest(bundle: BundleFS, now: datetime | None = None) -> bytes:
    ts = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    concepts = walk_concepts(bundle)
    entries = []
    for c in concepts:
        cid = c.concept_id
        entries.append({
            "concept_id": cid,
            "concept_path": c.rel_path,
            "access_path": f".odkn/access/{cid}.access.json" if bundle.exists(f".odkn/access/{cid}.access.json") else None,
            "policy_path": f".odkn/policy/{cid}.policy.json" if bundle.exists(f".odkn/policy/{cid}.policy.json") else None,
            "attestation_path": (
                f".odkn/attestations/concepts/{cid}.sig.json"
                if bundle.exists(f".odkn/attestations/concepts/{cid}.sig.json")
                else None
            ),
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


@dataclass
class BundleVerifyResult:
    reports: dict[str, VerificationReport] = field(default_factory=dict)
    access_reports: dict[str, VerificationReport] = field(default_factory=dict)
    policy_reports: dict[str, VerificationReport] = field(default_factory=dict)
    degraded_layers: dict[str, dict[str, str]] = field(default_factory=dict)
    bundle_findings: list[Finding] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    snapshot_valid_end: datetime | None = None


def _verify_dsse_localpubkey(
    entry: dict[str, Any],
    node_cfg: NodeTrustConfig,
    required_role: str = "",
) -> tuple[dict[str, Any] | None, AttributionResult | None, str, str]:
    """Verify a DSSE v1.0 Ed25519 envelope against NodeTrustConfig localpubkey keys.

    Returns (statement_dict, attribution, error_subcode, error_message).
    """
    prov_id = str(entry.get("provider_id") or "localpubkey")
    envelope = entry.get("envelope")
    if not isinstance(envelope, dict):
        return None, None, "SIG_INVALID_CRYPTO", "missing DSSE envelope"
    pt = str(envelope.get("payloadType") or "")
    b64_payload = str(envelope.get("payload") or "")
    sigs = envelope.get("signatures") or []
    if not pt or not b64_payload or not sigs:
        return None, None, "SIG_INVALID_CRYPTO", "incomplete DSSE envelope"
    try:
        payload_bytes = base64.b64decode(b64_payload, validate=True)
        stmt = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return None, None, "SIG_INVALID_CRYPTO", f"invalid DSSE payload: {exc}"

    sig_obj = sigs[0]
    key_id = str(sig_obj.get("keyid") or "")
    try:
        sig_bytes = base64.b64decode(str(sig_obj.get("sig") or ""), validate=True)
    except Exception as exc:
        return None, None, "SIG_INVALID_CRYPTO", f"invalid signature base64: {exc}"

    pae = dsse_pae(pt, payload_bytes)
    prov_override = node_cfg.providers.get(prov_id)

    candidate_keys: list[str] = []
    if prov_override and prov_override.enabled:
        candidate_keys.extend(prov_override.public_keys)
    if key_id.startswith("ed25519:") and key_id not in candidate_keys:
        candidate_keys.append(key_id)

    matched_key = ""
    for k in candidate_keys:
        if not k.startswith("ed25519:"):
            continue
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(k[len("ed25519:") :]))
            pub.verify(sig_bytes, pae)
            matched_key = k
            break
        except (ValueError, InvalidSignature):
            continue

    if not matched_key:
        return None, None, "SIG_INVALID_CRYPTO", f"Ed25519 signature verification failed for keyid {key_id!r}"

    trusted = bool(prov_override and prov_override.enabled and matched_key in prov_override.public_keys)
    if prov_override and matched_key in prov_override.revoked:
        return stmt, None, "SIG_REVOKED_OR_SUSPENDED", f"signing key {matched_key!r} is revoked"

    roles = list(prov_override.roles) if prov_override else []
    if trusted and required_role and roles and required_role not in roles:
        return stmt, None, "SIGNER_UNAUTHORIZED", f"signer lacks required role {required_role!r}"

    entity_type = prov_override.entity_type if prov_override else "individual"
    attr = AttributionResult(
        provider_id=prov_id,
        subject_id=matched_key,
        entity_type=entity_type,
        status="valid",
        trusted_by_node=trusted,
        roles=roles,
    )
    return stmt, attr, "", ""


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


def verify_bundle_fs(bundle: BundleFS, opts: VerifyOptions | None = None) -> BundleVerifyResult:
    """Verify all concept, index, access, and policy DSSE attestations offline in a single read pass."""
    opts = opts or VerifyOptions()
    now = (opts.now or datetime.now(UTC)).astimezone(UTC)
    res = BundleVerifyResult()

    # 1. Verify root index.sig.json if present.
    if bundle.exists("index.md"):
        idx_raw = bundle.read_bytes("index.md")
        idx_hash = sha256_hex(idx_raw)
        res.file_hashes["index.md"] = idx_hash
        if bundle.exists(".odkn/attestations/index.sig.json"):
            try:
                idx_sig = json.loads(bundle.read_bytes(".odkn/attestations/index.sig.json").decode("utf-8"))
                stmt, attr, subcode, msg = _verify_dsse_localpubkey(
                    idx_sig.get("attestation") or {}, opts.node_config,
                )
                if subcode:
                    res.bundle_findings.append(Finding(
                        code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                        path="index.md", message=msg,
                    ))
                else:
                    assert stmt is not None
                    subj_map = {s.get("name"): (s.get("digest") or {}).get("sha256", "") for s in stmt.get("subject") or []}
                    if subj_map.get("index.md", "").lower() != idx_hash.lower():
                        res.bundle_findings.append(Finding(
                            code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                            path="index.md", message="index.md sha256 mismatch against index.sig.json",
                        ))
                    elif attr and not attr.trusted_by_node and opts.min_trust != "discovery":
                        res.bundle_findings.append(Finding(
                            code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                            path="index.md", message="index.sig.json signer is not trusted by node",
                        ))
            except Exception as exc:
                res.bundle_findings.append(Finding(
                    code="ODKN-E007", subcode="INDEX_SIG_INVALID", severity=SEVERITY_ERROR,
                    path=".odkn/attestations/index.sig.json", message=f"invalid index.sig.json: {exc}",
                ))

    # 2. Verify concepts and Layer 2/3 descriptors.
    concepts = walk_concepts(bundle)
    for c in concepts:
        md_hash = sha256_hex(c.raw)
        res.file_hashes[c.rel_path] = md_hash
        asset_hashes: dict[str, str] = {}
        for asset in _collect_local_asset_paths(c):
            if bundle.exists(asset):
                h = sha256_hex(bundle.read_bytes(asset))
                asset_hashes[asset] = h
                res.file_hashes[asset] = h

        trust_tier, is_stale = _compute_trust_tier(c.doc.frontmatter, now)
        rep = VerificationReport(concept_id=c.concept_id, trust_tier=trust_tier, is_stale=is_stale)

        sig_rel = f".odkn/attestations/concepts/{c.concept_id}.sig.json"
        if bundle.exists(sig_rel):
            try:
                sig_doc = json.loads(bundle.read_bytes(sig_rel).decode("utf-8"))
                for att_entry in sig_doc.get("attestations") or []:
                    stmt, attr, subcode, msg = _verify_dsse_localpubkey(
                        att_entry, opts.node_config, required_role=ROLE_CONCEPT_SIGNER,
                    )
                    if subcode:
                        rep.diagnostics.append(Finding(
                            code="ODKN-E007", subcode=subcode, severity=SEVERITY_ERROR,
                            concept_id=c.concept_id, path=c.rel_path, message=msg,
                        ))
                        continue
                    assert stmt is not None and attr is not None
                    subj_map = {s.get("name"): (s.get("digest") or {}).get("sha256", "") for s in stmt.get("subject") or []}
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
        rep.crypto_tier = _crypto_tier_from_attrs(rep.verified_attributions)
        rep.crypto_verified = (rep.crypto_tier != "unsigned") and not has_e007
        res.reports[c.concept_id] = rep

        # Layer 2 (access) and Layer 3 (policy) independent DSSE envelopes.
        for layer, req_role, target_map in (
            ("access", ROLE_OPS_SIGNER, res.access_reports),
            ("policy", ROLE_GOVERNANCE_SIGNER, res.policy_reports),
        ):
            art_rel = f".odkn/{layer}/{c.concept_id}.{layer}.json"
            if not bundle.exists(art_rel):
                continue
            art_raw = bundle.read_bytes(art_rel)
            art_hash = sha256_hex(art_raw)
            res.file_hashes[art_rel] = art_hash
            lrep = VerificationReport(concept_id=c.concept_id)

            layer_sig_rel = f".odkn/attestations/{layer}/{c.concept_id}.{layer}.sig.json"
            if bundle.exists(layer_sig_rel):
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
                    lsig = json.loads(bundle.read_bytes(layer_sig_rel).decode("utf-8"))
                    for att_entry in lsig.get("attestations") or []:
                        stmt, attr, subcode, msg = _verify_dsse_localpubkey(
                            att_entry, opts.node_config, required_role=effective_role,
                        )
                        if subcode:
                            lrep.diagnostics.append(Finding(
                                code="ODKN-E007", subcode=subcode, severity=SEVERITY_ERROR,
                                concept_id=c.concept_id, path=art_rel, message=msg,
                            ))
                            continue
                        assert stmt is not None and attr is not None
                        subj_map = {s.get("name"): (s.get("digest") or {}).get("sha256", "") for s in stmt.get("subject") or []}
                        if subj_map.get(art_rel, "").lower() != art_hash.lower():
                            lrep.diagnostics.append(Finding(
                                code="ODKN-E007", subcode="SIG_ASSET_MISMATCH", severity=SEVERITY_ERROR,
                                concept_id=c.concept_id, path=art_rel,
                                message=f"sha256 mismatch for {art_rel}",
                            ))
                            continue
                        lrep.verified_attributions.append(attr)
                except Exception as exc:
                    lrep.diagnostics.append(Finding(
                        code="ODKN-E007", subcode="SIG_INVALID_CRYPTO", severity=SEVERITY_ERROR,
                        concept_id=c.concept_id, path=layer_sig_rel, message=str(exc),
                    ))
            l_e007 = any(d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR for d in lrep.diagnostics)
            lrep.crypto_tier = _crypto_tier_from_attrs(lrep.verified_attributions)
            lrep.crypto_verified = (lrep.crypto_tier != "unsigned") and not l_e007
            if l_e007:
                res.degraded_layers.setdefault(c.concept_id, {})[layer] = "ODKN-E007"
            target_map[c.concept_id] = lrep

    return res
