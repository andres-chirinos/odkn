"""Manifest generation workflow producing .odkn/manifest.json bytes."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

from ..domain.models import SCHEMA_VERSION
from ..domain.okf_rules import CONTROL_PLANE_MAX_BYTES, format_rfc3339_utc, sha256_hex
from ..domain.ports import FrontmatterParserFn, ReadableBundlePort
from ..domain.trust_policy import VALID_ATTESTATION_ROLES
from .validate_bundle import walk_concepts_workflow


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
                if isinstance(role, str) and role in VALID_ATTESTATION_ROLES:
                    roles.add(role)
    except Exception:
        return []
    return sorted(roles)


def generate_manifest_workflow(
    bundle: ReadableBundlePort,
    *,
    parse_document_fn: FrontmatterParserFn,
    now: datetime | None = None,
) -> bytes:
    """Generate .odkn/manifest.json conforming strictly to odkn-manifest.schema.json."""
    ts = format_rfc3339_utc(now or datetime.now(UTC))
    concepts = walk_concepts_workflow(bundle, parse_document_fn=parse_document_fn)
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
                sig_raw = bundle.read_bytes(sig_rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
                attestations.append(
                    {
                        "kind": kind,
                        "path": sig_rel,
                        "sha256": sha256_hex(sig_raw),
                        "attestation_roles": _extract_attestation_roles_from_sig(sig_raw),
                    }
                )

        entries.append(
            {
                "concept_id": cid,
                "access": access_ref,
                "policy": policy_ref,
                "attestations": attestations,
            }
        )

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "concepts": entries,
    }
    return (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
