"""Port-injected offline distribution profiling and observed_profile validation workflows."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from ..domain.drift_rules import (
    DEFAULT_PROFILE_MAX_BYTES,
    DEFAULT_PROFILE_MAX_ROWS,
    DRIFT_PROFILE_MAX_BYTES,
    _shed_observed_profile,
    is_temporal_order_valid,
    is_valid_wgs84_bbox,
)
from ..domain.models import SEVERITY_ERROR, SEVERITY_WARNING, Finding
from ..domain.okf_rules import format_rfc3339_utc, resolve_bundle_path, validate_concept_id
from ..domain.ports import (
    AtomicBundleWriterPort,
    ContractAdapterRegistry,
    ContractParserFn,
    FrontmatterParserFn,
    GitRevisionProbePort,
    ProfilerRegistry,
    ReadableBundlePort,
    SchemaValidatorFn,
)
from ..domain.security import scan_ipi
from .crosswalk_service import validate_crosswalk_csv_workflow
from .schema_index_service import extract_concept_contract_fields_workflow
from .validate_bundle import walk_concepts_workflow


def validate_observed_profile_workflow(
    profile_obj: Any,
    drift_rel: str,
    concept_id: str,
    *,
    observed_profile_schema: SchemaValidatorFn,
) -> tuple[dict[str, Any] | None, list[Finding]]:
    """Validate a single distribution's observed_profile in isolation (16 KiB -> IPI -> schema/semantics)."""
    if profile_obj is None:
        return None, []
    if not isinstance(profile_obj, dict):
        return None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_SCHEMA_INVALID",
                severity=SEVERITY_WARNING,
                concept_id=concept_id,
                path=drift_rel,
                message="observed_profile must be a JSON object",
            )
        ]

    encoded = json.dumps(profile_obj, separators=(",", ":")).encode("utf-8")
    if len(encoded) > DRIFT_PROFILE_MAX_BYTES:
        return None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_TOO_LARGE",
                severity=SEVERITY_WARNING,
                concept_id=concept_id,
                path=drift_rel,
                message=f"observed_profile exceeds {DRIFT_PROFILE_MAX_BYTES} bytes",
            )
        ]

    for chk in profile_obj.get("checks") or []:
        if isinstance(chk, dict):
            rref = chk.get("rule_ref")
            if isinstance(rref, str) and scan_ipi(rref):
                return None, [
                    Finding(
                        code="ODKN-W014",
                        subcode="DRIFT_IPI_REJECTED",
                        severity=SEVERITY_WARNING,
                        concept_id=concept_id,
                        path=drift_rel,
                        message="IPI payload detected in observed_profile.checks[].rule_ref",
                    )
                ]

    schema_err = observed_profile_schema(profile_obj)
    if schema_err:
        return None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_SCHEMA_INVALID",
                severity=SEVERITY_WARNING,
                concept_id=concept_id,
                path=drift_rel,
                message=f"observed_profile schema error: {schema_err}",
            )
        ]

    bbox = profile_obj.get("observed_bbox")
    if isinstance(bbox, list) and len(bbox) == 4 and not is_valid_wgs84_bbox(bbox):
        return None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_SCHEMA_INVALID",
                severity=SEVERITY_WARNING,
                concept_id=concept_id,
                path=drift_rel,
                message="observed_profile.observed_bbox violates WGS84 / south <= north",
            )
        ]

    obs_temp = profile_obj.get("observed_temporal")
    if isinstance(obs_temp, dict) and not is_temporal_order_valid(obs_temp.get("start"), obs_temp.get("end")):
        return None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_SCHEMA_INVALID",
                severity=SEVERITY_WARNING,
                concept_id=concept_id,
                path=drift_rel,
                message="observed_profile.observed_temporal start > end",
            )
        ]

    for pair in profile_obj.get("gap_intervals") or []:
        if isinstance(pair, list) and len(pair) == 2 and not is_temporal_order_valid(pair[0], pair[1]):
            return None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_SCHEMA_INVALID",
                    severity=SEVERITY_WARNING,
                    concept_id=concept_id,
                    path=drift_rel,
                    message="observed_profile.gap_intervals entry has start > end",
                )
            ]

    return profile_obj, []


def _iter_concept_distributions(frontmatter: dict[str, Any]) -> list[dict[str, Any]]:
    xodkn = frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return []
    raw_dists = xodkn.get("distributions")
    if isinstance(raw_dists, dict):
        return [raw_dists]
    if isinstance(raw_dists, list):
        return [d for d in raw_dists if isinstance(d, dict)]
    return []


def profile_bundle_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort,
    git_probe: GitRevisionProbePort,
    *,
    parse_document_fn: FrontmatterParserFn,
    parse_contract_fn: ContractParserFn,
    concept_drift_schema: SchemaValidatorFn,
    heartbeat_schema: SchemaValidatorFn,
    observed_profile_schema: SchemaValidatorFn,
    profiler_registry: ProfilerRegistry,
    contract_registry: ContractAdapterRegistry,
    concept_id: str | None = None,
    now: datetime | None = None,
    max_rows: int = DEFAULT_PROFILE_MAX_ROWS,
    max_bytes: int = DEFAULT_PROFILE_MAX_BYTES,
    strict: bool = False,
) -> dict[str, Any]:
    """Profile local distributions in a mutable bundle and write `.odkn/drift/` atomically."""
    if bundle.is_immutable:
        raise ValueError("profile requires a mutable bundle directory (archives are immutable)")

    now_dt = (now or datetime.now(UTC)).astimezone(UTC)
    now_iso = format_rfc3339_utc(now_dt)

    concepts = walk_concepts_workflow(bundle, parse_document_fn=parse_document_fn)
    if concept_id is not None:
        matched = [c for c in concepts if c.concept_id == concept_id]
        if not matched:
            raise KeyError(f"concept {concept_id!r} not found in bundle")
        concepts = matched

    pending_writes: list[tuple[str, dict[str, Any]]] = []
    profiled_ids: list[str] = []
    skipped: list[dict[str, str]] = []
    warnings: list[str] = []
    drifted_count = 0
    error_count = 0

    for c in concepts:
        dists = _iter_concept_distributions(c.doc.frontmatter)
        if not dists:
            continue

        c_fields, _ = extract_concept_contract_fields_workflow(
            bundle,
            c,
            contract_registry,
            parse_contract_fn=parse_contract_fn,
        )
        ctype = str(c.doc.frontmatter.get("type") or "").strip().lower()
        dist_drifts: list[dict[str, Any]] = []
        concept_drifted = False

        for dist in dists:
            raw_path = dist.get("path")
            raw_ref = dist.get("ref")
            media_type = str(dist.get("media_type") or "")

            if (
                not isinstance(raw_path, str)
                or not raw_path.strip()
                or raw_path.strip().startswith(("http://", "https://"))
            ):
                skipped.append(
                    {
                        "concept_id": c.concept_id,
                        "target": str(raw_ref or raw_path or ""),
                        "reason": "remote-only distribution",
                    }
                )
                continue

            local_path = raw_path.strip()
            try:
                rel = resolve_bundle_path(c.rel_path, local_path)
            except ValueError:
                rel = ""
            if not rel or not bundle.exists(rel):
                skipped.append(
                    {
                        "concept_id": c.concept_id,
                        "target": local_path,
                        "reason": "local distribution file not found",
                    }
                )
                if strict:
                    raise ValueError(f"local distribution {local_path!r} not found for {c.concept_id}")
                continue

            profiler = profiler_registry.resolve(media_type, rel)
            if profiler is None:
                skipped.append(
                    {
                        "concept_id": c.concept_id,
                        "target": rel,
                        "reason": f"no profiler registered for media_type={media_type!r}",
                    }
                )
                if strict:
                    raise ValueError(
                        f"unsupported local distribution {rel!r} (media_type={media_type!r}) under --strict"
                    )
                continue

            result = profiler.profile(
                bundle,
                rel,
                fields=c_fields,
                max_rows=max_rows,
                max_bytes=max_bytes,
                now=now_dt,
            )
            obs = dict(result.observed_profile)

            if ctype == "crosswalk":
                cw_findings = validate_crosswalk_csv_workflow(
                    bundle, c, rel, max_rows=max_rows, max_bytes=max_bytes
                )
                has_err = any(f.severity == SEVERITY_ERROR for f in cw_findings)
                has_warn = any(f.severity == SEVERITY_WARNING for f in cw_findings)
                cw_status = "fail" if has_err else ("warn" if has_warn else "pass")
                cw_sev = "error" if has_err else ("warning" if has_warn else "info")
                checks = list(obs.get("checks") or [])
                checks.append(
                    {
                        "rule_id": "crosswalk-integrity",
                        "status": cw_status,
                        "severity": cw_sev,
                        "affected_count": len(cw_findings),
                    }
                )
                obs["checks"] = checks
                obs = _shed_observed_profile(obs)

            drift_rel = f".odkn/drift/{c.concept_id}.json"
            validated_obs, obs_findings = validate_observed_profile_workflow(
                obs,
                drift_rel,
                c.concept_id,
                observed_profile_schema=observed_profile_schema,
            )
            if obs_findings:
                error_count += 1
                raise ValueError(
                    f"observed_profile validation failed for {c.concept_id}: {obs_findings[0].message}"
                )

            declared_sha = str(dist.get("sha256") or "").strip().lower()
            if declared_sha and result.target_sha256 and result.target_sha256.lower() != declared_sha:
                concept_drifted = True

            target_ref = str(raw_ref).strip() if isinstance(raw_ref, str) and raw_ref.strip() else rel
            dist_entry: dict[str, Any] = {
                "target_ref": target_ref,
                "target_sha256": result.target_sha256,
                "observed_profile": validated_obs,
            }
            dist_drifts.append(dist_entry)

        if not dist_drifts:
            continue

        validate_concept_id(c.concept_id)
        if concept_drifted:
            drifted_count += 1

        concept_doc: dict[str, Any] = {
            "concept_id": c.concept_id,
            "checked_at": now_iso,
            "status": "drifted" if concept_drifted else "ok",
            "evidence_class": "observed_attestation",
            "distributions": dist_drifts,
        }
        cd_err = concept_drift_schema(concept_doc)
        if cd_err:
            raise ValueError(f"conceptDrift schema validation failed for {c.concept_id}: {cd_err}")

        pending_writes.append((f".odkn/drift/{c.concept_id}.json", concept_doc))
        profiled_ids.append(c.concept_id)

    git_sha = git_probe.probe_main_sha()
    heartbeat_doc: dict[str, Any] = {
        "run_at": now_iso,
        "git_main_sha": git_sha,
        "concepts_checked": len(profiled_ids),
        "drifted_count": drifted_count,
        "error_count": error_count,
    }
    hb_err = heartbeat_schema(heartbeat_doc)
    if hb_err:
        raise ValueError(f"runHeartbeat schema validation failed: {hb_err}")

    for rel_out, payload in pending_writes:
        writer.write_text_atomic(rel_out, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    writer.write_text_atomic(".odkn/drift/_run.json", json.dumps(heartbeat_doc, indent=2, sort_keys=True) + "\n")

    return {
        "run_heartbeat": heartbeat_doc,
        "profiled": profiled_ids,
        "skipped": skipped,
        "warnings": warnings,
    }
