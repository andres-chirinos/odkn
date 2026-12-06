"""Role-scoped DSSE v1.0 signing workflows writing atomically via AtomicBundleWriterPort."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from ..domain.memory_bundle import OverlayBundle
from ..domain.models import (
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_CUSTODIAN,
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    SCHEMA_VERSION,
    ConceptEntry,
)
from ..domain.okf_rules import (
    CONTROL_PLANE_MAX_BYTES,
    DEFAULT_SNAPSHOT_TTL_DAYS,
    DSSE_MEDIA_TYPE,
    IN_TOTO_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    LOCALPUBKEY_PROVIDER_ID,
    ODKN_PREDICATE_TYPE,
    dsse_pae,
    extract_xodkn_local_paths,
    format_rfc3339_utc,
    sha256_hex,
)
from ..domain.ports import (
    AtomicBundleWriterPort,
    Ed25519SignFn,
    FrontmatterParserFn,
    ReadableBundlePort,
)
from ..domain.trust_policy import resolve_required_artifact_role
from .validate_bundle import walk_concepts_workflow
from .verify_bundle import extract_bundle_id_workflow, snapshot_covered_paths_workflow


def _make_dsse_entry_workflow(
    subjects: list[dict[str, Any]],
    signer_fn: Ed25519SignFn,
    *,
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
        predicate["attestation_role"] = str(attestation_role)
    if extra_predicate:
        predicate.update(extra_predicate)
    stmt = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": ODKN_PREDICATE_TYPE,
        "predicate": predicate,
    }
    payload_bytes = json.dumps(stmt, separators=(",", ":"), sort_keys=True).encode("utf-8")
    key_id, b64_sig = signer_fn(dsse_pae(IN_TOTO_PAYLOAD_TYPE, payload_bytes))
    return {
        "provider_id": provider_id,
        "mediaType": DSSE_MEDIA_TYPE,
        "envelope": {
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [{"keyid": key_id, "sig": b64_sig}],
        },
    }


def sign_concept_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort,
    concept_rel_path: str,
    signer_fn: Ed25519SignFn,
    *,
    parse_document_fn: FrontmatterParserFn,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    attestation_role: str = "",
    expires_at: datetime | None = None,
    generation: int = 1,
) -> str:
    clean_rel = concept_rel_path.lstrip("/")
    raw_md = bundle.read_bytes(clean_rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
    doc = parse_document_fn(raw_md)
    cid = clean_rel.removesuffix(".md")
    entry = ConceptEntry(concept_id=cid, rel_path=clean_rel, raw=raw_md, doc=doc)

    subjects = [{"name": clean_rel, "digest": {"sha256": sha256_hex(raw_md)}}]
    for _decl_p, asset in extract_xodkn_local_paths(entry.rel_path, entry.doc.frontmatter, include_superseded_by=False):
        subjects.append({"name": asset, "digest": {"sha256": bundle.sha256_file(asset)}})

    extra: dict[str, Any] = {}
    if expires_at is not None:
        extra["expires_at"] = format_rfc3339_utc(expires_at)

    att_entry = _make_dsse_entry_workflow(
        subjects,
        signer_fn,
        provider_id=provider_id,
        now=now,
        generation=generation,
        attestation_role=attestation_role,
        extra_predicate=extra,
    )
    sig_rel = f".odkn/attestations/concepts/{cid}.sig.json"
    container = {"schema_version": SCHEMA_VERSION, "concept_id": cid, "attestations": [att_entry]}
    writer.write_text_atomic(sig_rel, json.dumps(container, indent=2) + "\n")
    return sig_rel


def sign_artifact_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort,
    concept_id: str,
    layer: str,
    signer_fn: Ed25519SignFn,
    *,
    attestation_role: str = str(ATTESTATION_ROLE_CURATOR),
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    expires_at: datetime | None = None,
    generation: int = 1,
) -> str:
    if layer not in ("access", "policy"):
        raise ValueError(f"unsupported artifact layer {layer!r}")
    rel = f".odkn/{layer}/{concept_id}.{layer}.json"
    raw = bundle.read_bytes(rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
    if layer == "access":
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"invalid JSON in access descriptor {rel!r}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"access descriptor {rel!r} must be a JSON object")

    subjects = [{"name": rel, "digest": {"sha256": sha256_hex(raw)}}]
    extra: dict[str, Any] = {}
    if expires_at is not None:
        extra["expires_at"] = format_rfc3339_utc(expires_at)
    att_entry = _make_dsse_entry_workflow(
        subjects,
        signer_fn,
        provider_id=provider_id,
        now=now,
        generation=generation,
        attestation_role=attestation_role,
        extra_predicate=extra,
    )
    sig_rel = f".odkn/attestations/{layer}/{concept_id}.{layer}.sig.json"
    container = {"schema_version": SCHEMA_VERSION, "concept_id": concept_id, "attestations": [att_entry]}
    writer.write_text_atomic(sig_rel, json.dumps(container, indent=2) + "\n")
    return sig_rel


def sign_index_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort,
    signer_fn: Ed25519SignFn,
    *,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    expires_at: datetime | None = None,
    generation: int = 1,
) -> str:
    raw = bundle.read_bytes("index.md", max_bytes=CONTROL_PLANE_MAX_BYTES)
    subjects = [{"name": "index.md", "digest": {"sha256": sha256_hex(raw)}}]
    extra: dict[str, Any] = {}
    if expires_at is not None:
        extra["expires_at"] = format_rfc3339_utc(expires_at)
    att_entry = _make_dsse_entry_workflow(
        subjects,
        signer_fn,
        provider_id=provider_id,
        now=now,
        generation=generation,
        extra_predicate=extra,
    )
    sig_rel = ".odkn/attestations/index.sig.json"
    container = {"schema_version": SCHEMA_VERSION, "kind": "index", "attestation": att_entry}
    writer.write_text_atomic(sig_rel, json.dumps(container, indent=2) + "\n")
    return sig_rel


def sign_snapshot_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort,
    signer_fn: Ed25519SignFn,
    *,
    parse_document_fn: FrontmatterParserFn,
    expires_at: datetime | None = None,
    generation: int = 1,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
) -> str:
    if generation < 1:
        raise ValueError("snapshot generation must be >= 1")
    if not bundle.exists("index.md"):
        raise ValueError("cannot sign snapshot without index.md")
    bundle_id = extract_bundle_id_workflow(
        bundle.read_bytes("index.md", max_bytes=CONTROL_PLANE_MAX_BYTES),
        parse_document_fn=parse_document_fn,
    )
    if not bundle_id:
        raise ValueError("index.md must define x-odkn.did or x-odkn.base_uri for snapshot bundle_id")

    ts_now = (now or datetime.now(UTC)).astimezone(UTC)
    exp_dt = (expires_at or (ts_now + timedelta(days=DEFAULT_SNAPSHOT_TTL_DAYS))).astimezone(UTC)
    exp_str = format_rfc3339_utc(exp_dt)

    subjects = [
        {"name": rel, "digest": {"sha256": bundle.sha256_file(rel)}}
        for rel in snapshot_covered_paths_workflow(bundle)
    ]
    att_entry = _make_dsse_entry_workflow(
        subjects,
        signer_fn,
        provider_id=provider_id,
        now=ts_now,
        generation=generation,
        extra_predicate={"bundle_id": bundle_id, "expires_at": exp_str},
    )
    sig_rel = ".odkn/attestations/snapshot.sig.json"
    container = {
        "schema_version": SCHEMA_VERSION,
        "kind": "snapshot",
        "expires_at": exp_str,
        "attestation": att_entry,
    }
    writer.write_text_atomic(sig_rel, json.dumps(container, indent=2) + "\n")
    return sig_rel


def sign_bundle_layers_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort,
    role_signers: Mapping[str, Ed25519SignFn] | Callable[[str], Ed25519SignFn],
    *,
    parse_document_fn: FrontmatterParserFn,
    generation: int = 1,
    expires_at: datetime | None = None,
    now: datetime | None = None,
    attestation_role: str = str(ATTESTATION_ROLE_CUSTODIAN),
) -> dict[str, str]:
    """Orchestrate role-scoped signing across concept, access, policy, index, and snapshot layers."""

    def _get_signer(role: str) -> Ed25519SignFn:
        if callable(role_signers):
            return role_signers(str(role))
        if str(role) not in role_signers:
            raise ValueError(f"missing signing key for required role {str(role)!r}")
        return role_signers[str(role)]

    written: dict[str, str] = {}
    staged_bytes: dict[str, bytes] = {}

    class _StagingWriter:
        def write_text_atomic(self, rel_path: str, content: str, *, mode: int = 0o644) -> None:
            writer.write_text_atomic(rel_path, content, mode=mode)
            staged_bytes[rel_path.lstrip("/")] = content.encode("utf-8")

        def write_bytes_atomic(self, rel_path: str, data: bytes, *, mode: int = 0o644) -> None:
            writer.write_bytes_atomic(rel_path, data, mode=mode)
            staged_bytes[rel_path.lstrip("/")] = bytes(data)

    staging_writer = _StagingWriter()
    concepts = walk_concepts_workflow(bundle, parse_document_fn=parse_document_fn)
    for c in concepts:
        c_signer = _get_signer(str(ROLE_CONCEPT_SIGNER))
        written[f"concept:{c.concept_id}"] = sign_concept_workflow(
            bundle,
            staging_writer,
            c.rel_path,
            c_signer,
            parse_document_fn=parse_document_fn,
            now=now,
            attestation_role=attestation_role,
            expires_at=expires_at,
            generation=generation,
        )

        acc_rel = f".odkn/access/{c.concept_id}.access.json"
        if bundle.exists(acc_rel):
            acc_raw = bundle.read_bytes(acc_rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
            try:
                acc_doc = json.loads(acc_raw.decode("utf-8"))
            except Exception as exc:
                raise ValueError(f"invalid JSON in access descriptor {acc_rel!r}: {exc}") from exc
            if not isinstance(acc_doc, dict):
                raise ValueError(f"access descriptor {acc_rel!r} must be a JSON object")
            req_role = resolve_required_artifact_role("access", acc_doc)
            a_signer = _get_signer(req_role)
            written[f"access:{c.concept_id}"] = sign_artifact_workflow(
                bundle,
                staging_writer,
                c.concept_id,
                "access",
                a_signer,
                attestation_role=attestation_role,
                now=now,
                expires_at=expires_at,
                generation=generation,
            )

        pol_rel = f".odkn/policy/{c.concept_id}.policy.json"
        if bundle.exists(pol_rel):
            p_signer = _get_signer(str(ROLE_GOVERNANCE_SIGNER))
            written[f"policy:{c.concept_id}"] = sign_artifact_workflow(
                bundle,
                staging_writer,
                c.concept_id,
                "policy",
                p_signer,
                attestation_role=attestation_role,
                now=now,
                expires_at=expires_at,
                generation=generation,
            )

    if bundle.exists("index.md"):
        m_signer = _get_signer(str(ROLE_BUNDLE_MAINTAINER))
        written["index"] = sign_index_workflow(
            bundle, staging_writer, m_signer, now=now, expires_at=expires_at, generation=generation
        )
        if extract_bundle_id_workflow(
            bundle.read_bytes("index.md", max_bytes=CONTROL_PLANE_MAX_BYTES),
            parse_document_fn=parse_document_fn,
        ):
            snap_view = OverlayBundle(staged_bytes, bundle)
            written["snapshot"] = sign_snapshot_workflow(
                snap_view,
                staging_writer,
                m_signer,
                parse_document_fn=parse_document_fn,
                expires_at=expires_at,
                generation=generation,
                now=now,
            )

    return written
