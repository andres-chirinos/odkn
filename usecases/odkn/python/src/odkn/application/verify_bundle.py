"""Single-pass anti-TOCTOU DSSE verification and bundle key-harvesting workflows."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from ..domain.models import (
    ATTESTATION_ROLE_CUSTODIAN,
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    AttributionResult,
    BundleSizeLimitError,
    BundleVerifyResult,
    ConceptEntry,
    Finding,
    NodeProviderOverride,
    NodeTrustConfig,
    ProviderEvidence,
    VerificationReport,
)
from ..domain.okf_rules import (
    CONTROL_PLANE_MAX_BYTES,
    LOCALPUBKEY_PROVIDER_ID,
    extract_xodkn_local_paths,
    format_rfc3339_utc,
    is_concept_frontmatter,
    is_reserved_nav_path,
    parse_timestamp,
)
from ..domain.ports import (
    FrontmatterParserFn,
    ProviderLookupPort,
    ReadableBundlePort,
    SnapshotStateStorePort,
    VerificationContext,
    VerifyOptions,
)
from ..domain.trust_policy import (
    POISON_SUBCODES,
    compute_trust_tier,
    crypto_tier_from_attrs,
    match_custodian_subject,
    resolve_required_artifact_role,
)


def extract_bundle_id_workflow(index_raw: bytes, *, parse_document_fn: FrontmatterParserFn) -> str:
    doc = parse_document_fn(index_raw)
    xodkn = doc.frontmatter.get("x-odkn")
    if isinstance(xodkn, dict):
        for key in ("did", "base_uri"):
            val = xodkn.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def snapshot_covered_paths_workflow(bundle: ReadableBundlePort) -> list[str]:
    paths: list[str] = []
    if bundle.exists("index.md"):
        paths.append("index.md")
    for prefix in (".odkn/access", ".odkn/policy", ".odkn/attestations"):
        for rel in bundle.list_files(prefix):
            if rel == ".odkn/attestations/snapshot.sig.json":
                continue
            paths.append(rel)
    return sorted(set(paths))


def _read_verified_control_plane(
    bundle: ReadableBundlePort,
    rel_path: str,
    res: BundleVerifyResult,
    *,
    emit_bundle_finding: bool = True,
) -> tuple[bytes, str] | None:
    try:
        raw, sha = bundle.read_verified_blob(rel_path, max_bytes=CONTROL_PLANE_MAX_BYTES)
    except BundleSizeLimitError:
        res.oversize_paths.add(rel_path)
        if emit_bundle_finding:
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="CONTROL_PLANE_TOO_LARGE",
                    severity=SEVERITY_ERROR,
                    path=rel_path,
                    message=f"control-plane file exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
                )
            )
        return None
    res.file_bytes[rel_path] = raw
    res.file_hashes[rel_path] = sha
    return raw, sha


def _evaluate_entry_with_provider(
    entry: dict[str, Any],
    *,
    provider_lookup: ProviderLookupPort,
    node_cfg: NodeTrustConfig,
    bundle: ReadableBundlePort,
    now: datetime,
    required_role: str = "",
    concept_id: str = "",
    min_trust: str = "discovery",
    require_signed: bool = False,
) -> list[tuple[dict[str, Any] | None, AttributionResult | None, str, str, str]]:
    prov_id = str(entry.get("provider_id") or LOCALPUBKEY_PROVIDER_ID)
    prov_override = node_cfg.providers.get(prov_id) or NodeProviderOverride()

    try:
        provider = provider_lookup.resolve(prov_id, node_cfg)
    except ValueError as exc:
        return [(None, None, "ODKN-E007", "PROVIDER_COLLISION", str(exc))]
    except Exception as exc:
        return [(None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", f"provider resolution failed: {exc}")]

    if provider is None:
        return [
            (
                None,
                None,
                "ODKN-E007",
                "SIGNER_UNAUTHORIZED",
                f"provider {prov_id!r} is disabled or unavailable",
            )
        ]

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
            results.append(
                (ev.statement, None, "ODKN-E007", "SIG_INVALID_CRYPTO", "provider returned timezone-naive valid_until")
            )
            continue

        if ev.raw_status != "valid":
            sub = ev.error_subcode or (
                "SIG_REVOKED_OR_SUSPENDED" if ev.raw_status == "revoked" else "SIG_INVALID_CRYPTO"
            )
            msg = ev.error_message or f"provider reported status {ev.raw_status!r}"
            results.append((ev.statement, None, "ODKN-E007", sub, msg))
            continue

        stmt = ev.statement
        subject_id = ev.subject_id or ""
        if not isinstance(stmt, dict) or not subject_id:
            results.append(
                (None, None, "ODKN-E007", "SIG_INVALID_CRYPTO", "missing statement or subject_id in provider evidence")
            )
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

        if prov_id == LOCALPUBKEY_PROVIDER_ID:
            trusted = bool(prov_override.enabled and subject_id in prov_override.public_keys)
        else:
            trusted = bool(
                prov_override.enabled
                and (subject_id in prov_override.allowed_subjects or prov_override.trust_provider_verified)
            )

        roles = [str(r) for r in prov_override.roles] if prov_override.enabled else []
        if trusted and required_role and str(required_role) not in roles:
            results.append(
                (
                    stmt,
                    None,
                    "ODKN-E007",
                    "SIGNER_UNAUTHORIZED",
                    f"signer lacks required role {str(required_role)!r}",
                )
            )
            continue

        if concept_id and predicate.get("attestation_role") == str(ATTESTATION_ROLE_CUSTODIAN):
            expected_custodian = match_custodian_subject(node_cfg.custodians, concept_id)
            if expected_custodian is not None and subject_id != expected_custodian:
                results.append(
                    (
                        stmt,
                        None,
                        "ODKN-E007",
                        "AUTHORITY_CLAIM_UNAUTHORIZED",
                        f"signer {subject_id!r} is not authorized custodian for {concept_id!r}",
                    )
                )
                continue

        attr = AttributionResult(
            provider_id=prov_id,
            subject_id=subject_id,
            entity_type=str(prov_override.entity_type) if prov_override.enabled else "individual",
            status="valid",
            trusted_by_node=trusted,
            roles=roles,
            valid_until=format_rfc3339_utc(eff_exp) if eff_exp is not None else None,
        )
        results.append((stmt, attr, "", "", ""))

    return results


def _verify_snapshot(
    bundle: ReadableBundlePort,
    opts: VerifyOptions,
    provider_lookup: ProviderLookupPort,
    state_store: SnapshotStateStorePort,
    now: datetime,
    res: BundleVerifyResult,
    *,
    bundle_id: str,
    index_signer_subject_id: str,
) -> None:
    snap_rel = ".odkn/attestations/snapshot.sig.json"
    strict_mode = opts.require_signed or opts.min_trust in ("production", "regulated")

    if not bundle.exists(snap_rel):
        chk = state_store.verify_and_record(index_signer_subject_id, bundle_id, None)
        if not chk.ok or (bundle.is_immutable and strict_mode) or chk.prior_exists:
            res.snapshot_invalid = True
            sub = chk.subcode or ("SIG_ROLLBACK_DETECTED" if chk.prior_exists else "SNAPSHOT_MISSING")
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode=sub,
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message=chk.message or "missing required snapshot.sig.json",
                )
            )
        return

    snap_blob = _read_verified_control_plane(bundle, snap_rel, res)
    if snap_blob is None:
        res.snapshot_invalid = True
        return
    snap_raw, snap_sha = snap_blob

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
            provider_lookup=provider_lookup,
            node_cfg=opts.node_config,
            bundle=bundle,
            now=now,
            required_role=str(ROLE_BUNDLE_MAINTAINER),
            min_trust=opts.min_trust,
            require_signed=opts.require_signed,
        )
        valid_pairs: list[tuple[dict[str, Any], AttributionResult]] = []
        for stmt, attr, diag_code, subcode, msg in evals:
            if subcode == "SIG_EXPIRED":
                res.snapshot_invalid = strict_mode
                res.bundle_findings.append(
                    Finding(
                        code="ODKN-E007" if strict_mode else "ODKN-W008",
                        subcode="SNAPSHOT_EXPIRED",
                        severity=SEVERITY_ERROR if strict_mode else SEVERITY_WARNING,
                        path=snap_rel,
                        message=msg,
                    )
                )
                return
            if diag_code:
                res.snapshot_invalid = True
                res.bundle_findings.append(
                    Finding(
                        code=diag_code,
                        subcode=subcode,
                        severity=SEVERITY_ERROR,
                        path=snap_rel,
                        message=msg,
                    )
                )
                return
            assert stmt is not None and attr is not None
            valid_pairs.append((stmt, attr))

        if not valid_pairs:
            res.snapshot_invalid = True
            return

        stmt, attr = valid_pairs[0]
        if not attr.trusted_by_node and opts.min_trust != "discovery":
            res.snapshot_invalid = True
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="SIGNER_UNAUTHORIZED",
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message="snapshot.sig.json signer is not trusted by node",
                )
            )
            return

        pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
        pred_exp = parse_timestamp(pred.get("expires_at"))
        if pred_exp is None or pred_exp != outer_exp:
            res.snapshot_invalid = True
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="SIG_INVALID_CRYPTO",
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message="snapshot outer expires_at does not match signed predicate.expires_at",
                )
            )
            return

        if now >= outer_exp:
            res.snapshot_invalid = strict_mode
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007" if strict_mode else "ODKN-W008",
                    subcode="SNAPSHOT_EXPIRED",
                    severity=SEVERITY_ERROR if strict_mode else SEVERITY_WARNING,
                    path=snap_rel,
                    message=f"snapshot expired at {format_rfc3339_utc(outer_exp)}",
                )
            )
            return

        pred_bundle_id = str(pred.get("bundle_id") or "")
        if not pred_bundle_id or (bundle_id and pred_bundle_id != bundle_id):
            res.snapshot_invalid = True
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="SIG_INVALID_CRYPTO",
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message="snapshot predicate.bundle_id mismatch against index.md",
                )
            )
            return

        generation = pred.get("generation")
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
            res.snapshot_invalid = True
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="SIG_INVALID_CRYPTO",
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message="snapshot predicate.generation must be integer >= 1",
                )
            )
            return

        subj_map = {
            str(s.get("name") or ""): str((s.get("digest") or {}).get("sha256") or "").lower()
            for s in (stmt.get("subject") or [])
            if isinstance(s, dict)
        }
        actual_paths = set(snapshot_covered_paths_workflow(bundle))
        signed_paths = set(subj_map.keys())
        if actual_paths != signed_paths:
            res.snapshot_invalid = True
            missing = sorted(signed_paths - actual_paths)
            extra = sorted(actual_paths - signed_paths)
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="SIG_ASSET_OMITTED",
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message=f"snapshot subject set mismatch (missing={missing}, extra={extra})",
                )
            )
            return

        for rel in sorted(actual_paths):
            actual_h = res.file_hashes.get(rel) or bundle.sha256_file(rel)
            res.file_hashes[rel] = actual_h
            if subj_map.get(rel) != actual_h.lower():
                res.snapshot_invalid = True
                res.bundle_findings.append(
                    Finding(
                        code="ODKN-E007",
                        subcode="SIG_ASSET_MISMATCH",
                        severity=SEVERITY_ERROR,
                        path=rel,
                        message=f"snapshot sha256 mismatch for {rel}",
                    )
                )
                return

        anchor_signer = index_signer_subject_id or attr.subject_id
        chk = state_store.verify_and_record(anchor_signer, pred_bundle_id, (generation, snap_sha, now))
        if not chk.ok:
            res.snapshot_invalid = True
            res.bundle_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode=chk.subcode or "SIG_ROLLBACK_DETECTED",
                    severity=SEVERITY_ERROR,
                    path=snap_rel,
                    message=chk.message,
                )
            )
            return

        res.snapshot_valid_end = outer_exp
    except Exception as exc:
        res.snapshot_invalid = True
        res.bundle_findings.append(
            Finding(
                code="ODKN-E007",
                subcode="SIG_INVALID_CRYPTO",
                severity=SEVERITY_ERROR,
                path=snap_rel,
                message=f"invalid snapshot.sig.json: {exc}",
            )
        )


def verify_bundle_workflow(
    bundle: ReadableBundlePort,
    opts: VerifyOptions | None = None,
    *,
    parse_document_fn: FrontmatterParserFn,
    provider_lookup: ProviderLookupPort,
    state_store: SnapshotStateStorePort,
) -> BundleVerifyResult:
    """Verify all concept, index, snapshot, access, and policy attestations offline in one pass."""
    opts = opts or VerifyOptions()
    now = (opts.now or datetime.now(UTC)).astimezone(UTC)
    res = BundleVerifyResult()

    bundle_id = ""
    index_signer_subject_id = ""

    if bundle.exists("index.md"):
        idx_blob = _read_verified_control_plane(bundle, "index.md", res)
        if idx_blob is not None:
            idx_raw, idx_hash = idx_blob
            try:
                bundle_id = extract_bundle_id_workflow(idx_raw, parse_document_fn=parse_document_fn)
            except Exception:
                bundle_id = ""

            idx_sig_rel = ".odkn/attestations/index.sig.json"
            if bundle.exists(idx_sig_rel):
                idx_sig_blob = _read_verified_control_plane(bundle, idx_sig_rel, res)
                if idx_sig_blob is None:
                    res.bundle_findings.append(
                        Finding(
                            code="ODKN-E007",
                            subcode="INDEX_SIG_INVALID",
                            severity=SEVERITY_ERROR,
                            path=idx_sig_rel,
                            message="index.sig.json exceeds maximum control-plane size",
                        )
                    )
                else:
                    idx_sig_raw, _ = idx_sig_blob
                    try:
                        idx_sig = json.loads(idx_sig_raw.decode("utf-8"))
                        kind = idx_sig.get("kind")
                        if kind is not None and kind != "index":
                            raise ValueError(f"unexpected index.sig.json kind {kind!r}")
                        evals = _evaluate_entry_with_provider(
                            idx_sig.get("attestation") or {},
                            provider_lookup=provider_lookup,
                            node_cfg=opts.node_config,
                            bundle=bundle,
                            now=now,
                            required_role=str(ROLE_BUNDLE_MAINTAINER),
                            min_trust=opts.min_trust,
                            require_signed=opts.require_signed,
                        )
                        for stmt, attr, diag_code, _subcode, msg in evals:
                            if diag_code:
                                res.bundle_findings.append(
                                    Finding(
                                        code="ODKN-E007",
                                        subcode="INDEX_SIG_INVALID",
                                        severity=SEVERITY_ERROR,
                                        path="index.md",
                                        message=msg,
                                    )
                                )
                                continue
                            assert stmt is not None and attr is not None
                            subj_map = {
                                s.get("name"): (s.get("digest") or {}).get("sha256", "")
                                for s in (stmt.get("subject") or [])
                            }
                            if subj_map.get("index.md", "").lower() != idx_hash.lower():
                                res.bundle_findings.append(
                                    Finding(
                                        code="ODKN-E007",
                                        subcode="INDEX_SIG_INVALID",
                                        severity=SEVERITY_ERROR,
                                        path="index.md",
                                        message="index.md sha256 mismatch against index.sig.json",
                                    )
                                )
                            elif not attr.trusted_by_node and opts.min_trust != "discovery":
                                res.bundle_findings.append(
                                    Finding(
                                        code="ODKN-E007",
                                        subcode="INDEX_SIG_INVALID",
                                        severity=SEVERITY_ERROR,
                                        path="index.md",
                                        message="index.sig.json signer is not trusted by node",
                                    )
                                )
                            else:
                                index_signer_subject_id = attr.subject_id
                    except Exception as exc:
                        res.bundle_findings.append(
                            Finding(
                                code="ODKN-E007",
                                subcode="INDEX_SIG_INVALID",
                                severity=SEVERITY_ERROR,
                                path=idx_sig_rel,
                                message=f"invalid index.sig.json: {exc}",
                            )
                        )

    for rel in bundle.list_files():
        if not rel.endswith(".md"):
            continue
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts) or is_reserved_nav_path(rel):
            continue

        md_blob = _read_verified_control_plane(bundle, rel, res)
        if md_blob is None:
            res.has_unreadable_concepts = True
            continue
        raw_md, md_hash = md_blob
        try:
            doc = parse_document_fn(raw_md)
        except Exception:
            res.has_unreadable_concepts = True
            continue
        if not is_concept_frontmatter(doc.frontmatter):
            continue

        cid = rel[:-3]
        c = ConceptEntry(concept_id=cid, rel_path=rel, raw=raw_md, doc=doc)
        res.concepts[cid] = c

        asset_hashes: dict[str, str] = {}
        for _decl_p, asset in extract_xodkn_local_paths(c.rel_path, c.doc.frontmatter, include_superseded_by=False):
            if bundle.exists(asset):
                h = bundle.sha256_file(asset)
                asset_hashes[asset] = h
                res.file_hashes[asset] = h

        trust_tier, is_stale = compute_trust_tier(c.doc.frontmatter, now)
        rep = VerificationReport(concept_id=c.concept_id, trust_tier=trust_tier, is_stale=is_stale)

        sig_rel = f".odkn/attestations/concepts/{c.concept_id}.sig.json"
        if bundle.exists(sig_rel):
            sig_blob = _read_verified_control_plane(bundle, sig_rel, res, emit_bundle_finding=False)
            if sig_blob is None:
                rep.diagnostics.append(
                    Finding(
                        code="ODKN-E007",
                        subcode="CONTROL_PLANE_TOO_LARGE",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=sig_rel,
                        message=f"concept attestation exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
                    )
                )
            else:
                sig_raw, _ = sig_blob
                try:
                    sig_doc = json.loads(sig_raw.decode("utf-8"))
                    seen_signers: set[tuple[str, str]] = set()
                    for att_entry in sig_doc.get("attestations") or []:
                        evals = _evaluate_entry_with_provider(
                            att_entry,
                            provider_lookup=provider_lookup,
                            node_cfg=opts.node_config,
                            bundle=bundle,
                            now=now,
                            required_role=str(ROLE_CONCEPT_SIGNER),
                            concept_id=c.concept_id,
                            min_trust=opts.min_trust,
                            require_signed=opts.require_signed,
                        )
                        for stmt, attr, diag_code, subcode, msg in evals:
                            if diag_code:
                                sev = SEVERITY_WARNING if diag_code.startswith("ODKN-W") else SEVERITY_ERROR
                                rep.diagnostics.append(
                                    Finding(
                                        code=diag_code,
                                        subcode=subcode,
                                        severity=sev,
                                        concept_id=c.concept_id,
                                        path=c.rel_path,
                                        message=msg,
                                    )
                                )
                                continue
                            assert stmt is not None and attr is not None
                            signer_key = (attr.provider_id, attr.subject_id)
                            if signer_key in seen_signers:
                                rep.diagnostics.append(
                                    Finding(
                                        code="ODKN-E007",
                                        subcode="SIG_DUPLICATE_ENVELOPE",
                                        severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id,
                                        path=sig_rel,
                                        message=f"duplicate attestation signature from {signer_key[0]}:{signer_key[1]}",
                                    )
                                )
                                continue
                            seen_signers.add(signer_key)

                            subj_map = {
                                s.get("name"): (s.get("digest") or {}).get("sha256", "")
                                for s in (stmt.get("subject") or [])
                            }
                            if subj_map.get(c.rel_path, "").lower() != md_hash.lower():
                                rep.diagnostics.append(
                                    Finding(
                                        code="ODKN-E007",
                                        subcode="SIG_MD_MISMATCH",
                                        severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id,
                                        path=c.rel_path,
                                        message=f"sha256 mismatch for {c.rel_path}",
                                    )
                                )
                                continue
                            asset_ok = True
                            for asset_path, actual_h in asset_hashes.items():
                                decl_h = subj_map.get(asset_path)
                                if decl_h is None:
                                    rep.diagnostics.append(
                                        Finding(
                                            code="ODKN-E007",
                                            subcode="SIG_ASSET_OMITTED",
                                            severity=SEVERITY_ERROR,
                                            concept_id=c.concept_id,
                                            path=asset_path,
                                            message=f"local asset {asset_path} omitted from signature",
                                        )
                                    )
                                    asset_ok = False
                                elif decl_h.lower() != actual_h.lower():
                                    rep.diagnostics.append(
                                        Finding(
                                            code="ODKN-E007",
                                            subcode="SIG_ASSET_MISMATCH",
                                            severity=SEVERITY_ERROR,
                                            concept_id=c.concept_id,
                                            path=asset_path,
                                            message=f"local asset {asset_path} sha256 mismatch",
                                        )
                                    )
                                    asset_ok = False
                            if not asset_ok:
                                continue
                            if not attr.trusted_by_node:
                                sev = SEVERITY_WARNING if opts.min_trust == "discovery" else SEVERITY_ERROR
                                code = "ODKN-W010" if opts.min_trust == "discovery" else "ODKN-E007"
                                rep.diagnostics.append(
                                    Finding(
                                        code=code,
                                        subcode="SIGNER_UNAUTHORIZED",
                                        severity=sev,
                                        concept_id=c.concept_id,
                                        path=c.rel_path,
                                        message=f"signer {attr.subject_id} not in node trust_providers.yaml",
                                    )
                                )
                            pred_obj = stmt.get("predicate") if isinstance(stmt, dict) else None
                            att_role = str(pred_obj.get("attestation_role") or "") if isinstance(pred_obj, dict) else ""
                            res.concept_attestation_roles.setdefault(c.concept_id, {})[signer_key] = att_role
                            rep.verified_attributions.append(attr)
                except Exception as exc:
                    rep.diagnostics.append(
                        Finding(
                            code="ODKN-E007",
                            subcode="SIG_INVALID_CRYPTO",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=sig_rel,
                            message=f"invalid attestation JSON: {exc}",
                        )
                    )
        elif opts.require_signed:
            rep.diagnostics.append(
                Finding(
                    code="ODKN-E008",
                    subcode="ATTESTATION_MISSING_STRICT",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message="missing concept attestation in strict mode",
                )
            )

        has_e007 = any(d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR for d in rep.diagnostics)
        poisoned = any(d.subcode in POISON_SUBCODES for d in rep.diagnostics)
        rep.crypto_tier = crypto_tier_from_attrs(rep.verified_attributions)
        rep.crypto_verified = (rep.crypto_tier != "unsigned") and not has_e007 and not poisoned
        res.reports[c.concept_id] = rep

        for layer, req_role, target_map in (
            ("access", str(ROLE_OPS_SIGNER), res.access_reports),
            ("policy", str(ROLE_GOVERNANCE_SIGNER), res.policy_reports),
        ):
            art_rel = f".odkn/{layer}/{c.concept_id}.{layer}.json"
            if not bundle.exists(art_rel):
                continue
            lrep = VerificationReport(concept_id=c.concept_id)
            art_blob = _read_verified_control_plane(bundle, art_rel, res, emit_bundle_finding=False)
            if art_blob is None:
                lrep.diagnostics.append(
                    Finding(
                        code="ODKN-E007",
                        subcode="CONTROL_PLANE_TOO_LARGE",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=art_rel,
                        message=f"control-plane file exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
                    )
                )
                res.degraded_layers.setdefault(c.concept_id, {})[layer] = "ODKN-E007"
                target_map[c.concept_id] = lrep
                continue

            art_raw, art_hash = art_blob
            parsed_art_dict: dict[str, Any] | None = None
            access_malformed = False
            if layer == "access":
                try:
                    parsed_art = json.loads(art_raw.decode("utf-8"))
                    if isinstance(parsed_art, dict):
                        parsed_art_dict = parsed_art
                    else:
                        access_malformed = True
                except Exception:
                    access_malformed = True
                if access_malformed:
                    lrep.diagnostics.append(
                        Finding(
                            code="ODKN-E010",
                            subcode="ACCESS_SCHEMA_INVALID",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=art_rel,
                            message="invalid JSON object in access descriptor",
                        )
                    )
                    res.degraded_layers.setdefault(c.concept_id, {})["access"] = "ODKN-E010"

            layer_sig_rel = f".odkn/attestations/{layer}/{c.concept_id}.{layer}.sig.json"
            if bundle.exists(layer_sig_rel) and not access_malformed:
                lsig_blob = _read_verified_control_plane(bundle, layer_sig_rel, res, emit_bundle_finding=False)
                if lsig_blob is None:
                    lrep.diagnostics.append(
                        Finding(
                            code="ODKN-E007",
                            subcode="CONTROL_PLANE_TOO_LARGE",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=layer_sig_rel,
                            message=f"layer signature exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
                        )
                    )
                else:
                    lsig_raw, _ = lsig_blob
                    effective_role = (
                        resolve_required_artifact_role("access", parsed_art_dict)
                        if layer == "access"
                        else req_role
                    )
                    try:
                        lsig = json.loads(lsig_raw.decode("utf-8"))
                        seen_layer_signers: set[tuple[str, str]] = set()
                        for att_entry in lsig.get("attestations") or []:
                            evals = _evaluate_entry_with_provider(
                                att_entry,
                                provider_lookup=provider_lookup,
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
                                    lrep.diagnostics.append(
                                        Finding(
                                            code=diag_code,
                                            subcode=subcode,
                                            severity=sev,
                                            concept_id=c.concept_id,
                                            path=art_rel,
                                            message=msg,
                                        )
                                    )
                                    continue
                                assert stmt is not None and attr is not None
                                skey = (attr.provider_id, attr.subject_id)
                                if skey in seen_layer_signers:
                                    lrep.diagnostics.append(
                                        Finding(
                                            code="ODKN-E007",
                                            subcode="SIG_DUPLICATE_ENVELOPE",
                                            severity=SEVERITY_ERROR,
                                            concept_id=c.concept_id,
                                            path=layer_sig_rel,
                                            message=f"duplicate layer signature from {skey[0]}:{skey[1]}",
                                        )
                                    )
                                    continue
                                seen_layer_signers.add(skey)
                                subj_map = {
                                    s.get("name"): (s.get("digest") or {}).get("sha256", "")
                                    for s in (stmt.get("subject") or [])
                                }
                                if subj_map.get(art_rel, "").lower() != art_hash.lower():
                                    lrep.diagnostics.append(
                                        Finding(
                                            code="ODKN-E007",
                                            subcode="SIG_ASSET_MISMATCH",
                                            severity=SEVERITY_ERROR,
                                            concept_id=c.concept_id,
                                            path=art_rel,
                                            message=f"sha256 mismatch for {art_rel}",
                                        )
                                    )
                                    continue
                                if not attr.trusted_by_node:
                                    sev = SEVERITY_WARNING if opts.min_trust == "discovery" else SEVERITY_ERROR
                                    code = "ODKN-W010" if opts.min_trust == "discovery" else "ODKN-E007"
                                    lrep.diagnostics.append(
                                        Finding(
                                            code=code,
                                            subcode="SIGNER_UNAUTHORIZED",
                                            severity=sev,
                                            concept_id=c.concept_id,
                                            path=art_rel,
                                            message=f"layer signer {attr.subject_id} not trusted by node",
                                        )
                                    )
                                lrep.verified_attributions.append(attr)
                    except Exception as exc:
                        lrep.diagnostics.append(
                            Finding(
                                code="ODKN-E007",
                                subcode="SIG_INVALID_CRYPTO",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=layer_sig_rel,
                                message=str(exc),
                            )
                        )

            l_e007 = any(d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR for d in lrep.diagnostics)
            l_poison = any(d.subcode in POISON_SUBCODES for d in lrep.diagnostics)
            lrep.crypto_tier = crypto_tier_from_attrs(lrep.verified_attributions)
            lrep.crypto_verified = (
                (lrep.crypto_tier != "unsigned") and not l_e007 and not l_poison and not access_malformed
            )
            if l_e007 or l_poison:
                res.degraded_layers.setdefault(c.concept_id, {})[layer] = "ODKN-E007"
            target_map[c.concept_id] = lrep

    _verify_snapshot(
        bundle,
        opts,
        provider_lookup,
        state_store,
        now,
        res,
        bundle_id=bundle_id,
        index_signer_subject_id=index_signer_subject_id,
    )
    return res


def harvest_bundle_trust_keys_workflow(bundle: ReadableBundlePort) -> tuple[list[str], set[str]]:
    """Harvest `ed25519:<hex>` key IDs and required SignerRoles present in `.odkn/attestations/`."""
    discovered_kids: list[str] = []
    roles_seen: set[str] = set()
    for rel in bundle.list_files(".odkn/attestations"):
        if not rel.endswith(".sig.json"):
            continue
        try:
            doc = json.loads(bundle.read_bytes(rel, max_bytes=CONTROL_PLANE_MAX_BYTES).decode("utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        entries: list[Any] = []
        if isinstance(doc.get("attestations"), list):
            entries.extend(doc["attestations"])
        elif isinstance(doc.get("attestation"), dict):
            entries.append(doc["attestation"])
        for ent in entries:
            if not isinstance(ent, dict):
                continue
            env = ent.get("envelope")
            if not isinstance(env, dict):
                continue
            for sig in env.get("signatures") or []:
                if isinstance(sig, dict):
                    kid = sig.get("keyid")
                    if isinstance(kid, str) and kid.startswith("ed25519:") and kid not in discovered_kids:
                        discovered_kids.append(kid)
        if "/concepts/" in rel:
            roles_seen.add("concept_signer")
        elif "/access/" in rel:
            roles_seen.add("ops_signer")
        elif "/policy/" in rel:
            roles_seen.add("governance_signer")
        elif rel.endswith(("index.sig.json", "snapshot.sig.json")):
            roles_seen.add("bundle_maintainer")
    return discovered_kids, roles_seen
