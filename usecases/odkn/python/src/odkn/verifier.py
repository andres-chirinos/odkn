"""Unified fail-closed BundleVerifier shared by the Python SDK, `odkn verify`, and `odkn mcp`."""

from __future__ import annotations

import json
import posixpath
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .attestation import (
    VerifyOptions,
    format_rfc3339_utc,
    load_node_trust_config,
    sha256_hex,
    verify_bundle_fs,
)
from .models import (
    ODKN_VERSION,
    SCHEMA_VERSION,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    Finding,
    NodeTrustConfig,
    VerificationReport,
    VerifyConceptResult,
)
from .okf import BundleFS, ConceptEntry, parse_document, parse_timestamp, resolve_bundle_path
from .packager import open_bundle
from .providers import ProviderRegistry, VerificationProvider
from .schemas import load_def_validator
from .tlp import (
    TLP_GREEN,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    is_restricted_tlp,
    parse_tlp,
    tlp_rank,
)
from .validator import scan_ipi

DRIFT_MAX_BYTES = 256 << 10
DRIFT_PROFILE_MAX_BYTES = 16 << 10
DRIFT_HEARTBEAT_MAX_BYTES = 16 << 10
DRIFT_SUMMARY_MAX_CHARS = 512
_DRIFT_DIST_ALLOWLIST = (
    "target_ref",
    "target_sha256",
    "probe_sha256",
    "status",
    "http_status",
    "etag",
    "content_length",
    "last_modified",
    "range_probe",
    "observed_profile",
)


def passes_min_trust(rep: VerificationReport | None, min_trust: str) -> bool:
    if rep is None:
        return False
    for d in rep.diagnostics:
        if d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR:
            return False
    if min_trust in ("", "discovery"):
        return True
    if min_trust == "production":
        return rep.crypto_verified and rep.crypto_tier in ("human-signed", "institution-signed")
    if min_trust == "regulated":
        return (
            rep.trust_tier == "human-reviewed"
            and not rep.is_stale
            and rep.crypto_verified
            and rep.crypto_tier == "institution-signed"
        )
    return False


def passes_descriptor_min_trust(
    rep: VerificationReport | None,
    min_trust: str,
    require_human_or_inst: bool = False,
) -> bool:
    if rep is not None:
        for d in rep.diagnostics:
            if d.code == "ODKN-E007" and d.severity == SEVERITY_ERROR:
                return False
    if min_trust in ("", "discovery"):
        return True
    if rep is None or not rep.crypto_verified:
        return False
    if min_trust == "production":
        if require_human_or_inst:
            return rep.crypto_tier in ("human-signed", "institution-signed")
        return rep.crypto_tier in ("automation-signed", "human-signed", "institution-signed")
    if min_trust == "regulated":
        return rep.crypto_tier in ("human-signed", "institution-signed")
    return False


def _validate_observed_profile(
    profile_obj: Any,
    drift_rel: str,
    concept_id: str,
) -> tuple[dict[str, Any] | None, list[Finding]]:
    """Validate a single distribution's observed_profile in isolation (16 KiB -> IPI -> schema/semantics)."""
    if profile_obj is None:
        return None, []
    if not isinstance(profile_obj, dict):
        return None, [Finding(
            code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
            concept_id=concept_id, path=drift_rel, message="observed_profile must be a JSON object",
        )]
    encoded = json.dumps(profile_obj, separators=(",", ":")).encode("utf-8")
    if len(encoded) > DRIFT_PROFILE_MAX_BYTES:
        return None, [Finding(
            code="ODKN-W014", subcode="DRIFT_TOO_LARGE", severity=SEVERITY_WARNING,
            concept_id=concept_id, path=drift_rel,
            message=f"observed_profile exceeds {DRIFT_PROFILE_MAX_BYTES} bytes",
        )]

    for chk in profile_obj.get("checks") or []:
        if isinstance(chk, dict):
            rref = chk.get("rule_ref")
            if isinstance(rref, str) and scan_ipi(rref):
                return None, [Finding(
                    code="ODKN-W014", subcode="DRIFT_IPI_REJECTED", severity=SEVERITY_WARNING,
                    concept_id=concept_id, path=drift_rel,
                    message="IPI payload detected in observed_profile.checks[].rule_ref",
                )]

    validator = load_def_validator("odkn-drift", "observedProfile")
    errs = list(validator.iter_errors(profile_obj))
    if errs:
        return None, [Finding(
            code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
            concept_id=concept_id, path=drift_rel,
            message=f"observed_profile schema error: {errs[0].message}",
        )]

    bbox = profile_obj.get("observed_bbox")
    if isinstance(bbox, list) and len(bbox) == 4:
        w, s, e, n = bbox
        if not (-180 <= w <= 180 and -180 <= e <= 180 and -90 <= s <= 90 and -90 <= n <= 90 and s <= n):
            return None, [Finding(
                code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
                concept_id=concept_id, path=drift_rel,
                message="observed_profile.observed_bbox violates WGS84 / south <= north",
            )]

    obs_temp = profile_obj.get("observed_temporal")
    if isinstance(obs_temp, dict):
        t_start = parse_timestamp(obs_temp.get("start"))
        t_end = parse_timestamp(obs_temp.get("end"))
        if t_start is not None and t_end is not None and t_start > t_end:
            return None, [Finding(
                code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
                concept_id=concept_id, path=drift_rel,
                message="observed_profile.observed_temporal start > end",
            )]

    for pair in profile_obj.get("gap_intervals") or []:
        if isinstance(pair, list) and len(pair) == 2:
            g_start = parse_timestamp(pair[0])
            g_end = parse_timestamp(pair[1])
            if g_start is not None and g_end is not None and g_start > g_end:
                return None, [Finding(
                    code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
                    concept_id=concept_id, path=drift_rel,
                    message="observed_profile.gap_intervals entry has start > end",
                )]

    return profile_obj, []


def _ingest_offline_drift(
    bundle: BundleFS,
    concept_id: str,
) -> tuple[str, dict[str, Any] | None, list[Finding]]:
    """Read and sanitize non-authoritative .odkn/drift/<concept_id>.json offline with ODKN-W014 diagnostics."""
    drift_rel = f".odkn/drift/{concept_id}.json"
    if not bundle.exists(drift_rel):
        return "unknown", None, []
    try:
        raw = bundle.read_bytes(drift_rel)
        if len(raw) > DRIFT_MAX_BYTES:
            return "unknown", None, [Finding(
                code="ODKN-W014", subcode="DRIFT_TOO_LARGE", severity=SEVERITY_WARNING,
                concept_id=concept_id, path=drift_rel,
                message=f"drift file exceeds {DRIFT_MAX_BYTES} bytes",
            )]
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            return "unknown", None, [Finding(
                code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
                concept_id=concept_id, path=drift_rel, message="drift document must be a JSON object",
            )]

        # Validate conceptDrift on a shallow copy with observed_profile stripped so a bad profile
        # only degrades that distribution's observed_profile without collapsing concept drift_status.
        doc_for_envelope = dict(doc)
        if isinstance(doc.get("distributions"), list):
            doc_for_envelope["distributions"] = [
                {k: v for k, v in d.items() if k != "observed_profile"} if isinstance(d, dict) else d
                for d in doc["distributions"]
            ]

        validator = load_def_validator("odkn-drift", "conceptDrift")
        errs = list(validator.iter_errors(doc_for_envelope))
        if errs:
            return "unknown", None, [Finding(
                code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
                concept_id=concept_id, path=drift_rel,
                message=f"conceptDrift schema error: {errs[0].message}",
            )]
        if doc.get("concept_id") != concept_id:
            return "unknown", None, [Finding(
                code="ODKN-W014", subcode="DRIFT_CONCEPT_MISMATCH", severity=SEVERITY_WARNING,
                concept_id=concept_id, path=drift_rel,
                message=f"drift concept_id {doc.get('concept_id')!r} != {concept_id!r}",
            )]

        summary = doc.get("summary")
        if isinstance(summary, str):
            summary = summary[:DRIFT_SUMMARY_MAX_CHARS]
            if scan_ipi(summary):
                return "unknown", None, [Finding(
                    code="ODKN-W014", subcode="DRIFT_IPI_REJECTED", severity=SEVERITY_WARNING,
                    concept_id=concept_id, path=drift_rel,
                    message="IPI payload detected in drift summary",
                )]

        diags: list[Finding] = []
        clean_dists: list[dict[str, Any]] = []
        for dist in doc.get("distributions") or []:
            if not isinstance(dist, dict):
                continue
            for scan_field in ("target_ref", "etag"):
                val = dist.get(scan_field)
                if isinstance(val, str) and scan_ipi(val):
                    return "unknown", None, [Finding(
                        code="ODKN-W014", subcode="DRIFT_IPI_REJECTED", severity=SEVERITY_WARNING,
                        concept_id=concept_id, path=drift_rel,
                        message=f"IPI payload detected in drift distribution {scan_field}",
                    )]
            projected = {k: dist[k] for k in _DRIFT_DIST_ALLOWLIST if k in dist and k != "observed_profile"}
            if "observed_profile" in dist:
                valid_prof, prof_diags = _validate_observed_profile(dist.get("observed_profile"), drift_rel, concept_id)
                diags.extend(prof_diags)
                projected["observed_profile"] = valid_prof
            clean_dists.append(projected)

        status = str(doc.get("status") or "unknown")
        observed: dict[str, Any] = {
            "status": status,
            "checked_at": doc.get("checked_at"),
            "distributions": clean_dists,
        }
        if isinstance(summary, str):
            observed["summary"] = summary
        return status, observed, diags
    except Exception as exc:
        return "unknown", None, [Finding(
            code="ODKN-W014", subcode="DRIFT_SCHEMA_INVALID", severity=SEVERITY_WARNING,
            concept_id=concept_id, path=drift_rel, message=f"drift parse error: {exc}",
        )]


def _ingest_drift_heartbeat(bundle: BundleFS) -> tuple[str | None, str | None, list[Finding]]:
    """Ingest optional .odkn/drift/_run.json heartbeat (<= 16 KiB) with non-fatal ODKN-W014 diagnostics."""
    hb_rel = ".odkn/drift/_run.json"
    if not bundle.exists(hb_rel):
        return None, None, []
    try:
        raw = bundle.read_bytes(hb_rel)
        if len(raw) > DRIFT_HEARTBEAT_MAX_BYTES:
            return None, None, [Finding(
                code="ODKN-W014", subcode="DRIFT_HEARTBEAT_INVALID", severity=SEVERITY_WARNING,
                path=hb_rel, message=f"_run.json exceeds {DRIFT_HEARTBEAT_MAX_BYTES} bytes",
            )]
        doc = json.loads(raw.decode("utf-8"))
        validator = load_def_validator("odkn-drift", "runHeartbeat")
        errs = list(validator.iter_errors(doc))
        if errs:
            return None, None, [Finding(
                code="ODKN-W014", subcode="DRIFT_HEARTBEAT_INVALID", severity=SEVERITY_WARNING,
                path=hb_rel, message=f"runHeartbeat schema error: {errs[0].message}",
            )]
        return str(doc.get("run_at") or ""), str(doc.get("git_main_sha") or ""), []
    except Exception as exc:
        return None, None, [Finding(
            code="ODKN-W014", subcode="DRIFT_HEARTBEAT_INVALID", severity=SEVERITY_WARNING,
            path=hb_rel, message=f"invalid _run.json heartbeat: {exc}",
        )]


@dataclass
class _CachedConcept:
    entry: ConceptEntry
    report: VerificationReport
    access_report: VerificationReport | None = None
    policy_report: VerificationReport | None = None
    access_descriptor: dict[str, Any] | None = None
    governance_hint: dict[str, Any] | None = None
    degraded_layers: dict[str, str] = field(default_factory=dict)
    policy_corrupted: bool = False
    effective_tlp: str = ""
    restricted: bool = False
    allow_external_llm: bool = True
    verified_hashes: dict[str, str] = field(default_factory=dict)
    resolved_local_paths: dict[str, str] = field(default_factory=dict)


class BundleVerifier:
    """Single source of truth for offline fail-closed verification, TLP enforcement, and caching."""

    def __init__(
        self,
        bundle_path: str | Path | BundleFS,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        now: datetime | None = None,
        *,
        providers: ProviderRegistry | Mapping[str, VerificationProvider] | None = None,
        state_dir: str | Path | None = None,
        allow_default_paths: bool = True,
    ) -> None:
        self._source = bundle_path
        self.min_trust = min_trust or "discovery"
        self.allow_default_paths = allow_default_paths
        self.node_config = (
            node_config
            if node_config is not None
            else load_node_trust_config("", allow_default_paths=allow_default_paths)
        )
        self._providers = providers
        self._state_dir = Path(state_dir) if state_dir is not None else None
        self._fixed_now = now
        self.bundle: BundleFS = bundle_path if isinstance(bundle_path, BundleFS) else open_bundle(bundle_path)

        self.bundle_tlp_ceiling: str = ""
        self.bundle_restricted: bool = False
        self.bundle_findings: list[Finding] = []
        self.index_sig_invalid: bool = False
        self.snapshot_invalid: bool = False
        self.snapshot_valid_end: str | None = None
        self.drift_heartbeat_at: str | None = None
        self.drift_git_main_sha: str | None = None
        self._cache: dict[str, _CachedConcept] = {}
        self.reload()

    def reload(self) -> None:
        if not isinstance(self._source, BundleFS):
            self.bundle = open_bundle(self._source)

        now = self._fixed_now or datetime.now(UTC)
        vres = verify_bundle_fs(
            self.bundle,
            VerifyOptions(
                node_config=self.node_config,
                min_trust=self.min_trust,
                now=now,
                providers=self._providers,
                state_dir=self._state_dir,
            ),
        )
        self.bundle_findings = list(vres.bundle_findings)
        self.index_sig_invalid = any(
            bf.subcode == "INDEX_SIG_INVALID" and bf.severity == SEVERITY_ERROR
            for bf in self.bundle_findings
        )
        self.snapshot_invalid = vres.snapshot_invalid
        self.snapshot_valid_end = (
            format_rfc3339_utc(vres.snapshot_valid_end) if vres.snapshot_valid_end is not None else None
        )
        hb_at, hb_sha, hb_diags = _ingest_drift_heartbeat(self.bundle)
        self.drift_heartbeat_at = hb_at
        self.drift_git_main_sha = hb_sha
        if hb_diags:
            self.bundle_findings.extend(hb_diags)

        # Single-read: consume index.md bytes already verified in memory.
        ceiling = ""
        idx_raw = vres.file_bytes.get("index.md")
        if idx_raw is not None:
            try:
                idx_doc = parse_document(idx_raw)
                raw_c, present = extract_bundle_tlp_ceiling(idx_doc.frontmatter)
                if present:
                    canon, _, ok = parse_tlp(raw_c)
                    if ok:
                        ceiling = canon
            except Exception:
                pass
        self.bundle_tlp_ceiling = ceiling
        self.bundle_restricted = is_restricted_tlp(ceiling)

        next_cache: dict[str, _CachedConcept] = {}
        for cid in sorted(vres.concepts.keys()):
            c = vres.concepts[cid]
            rep = vres.reports.get(c.concept_id)
            if rep is None:
                continue

            drift_status, observed, drift_diags = _ingest_offline_drift(self.bundle, c.concept_id)
            rep.drift_status = drift_status
            rep.observed_attestation = observed
            if drift_diags:
                rep.diagnostics.extend(drift_diags)

            valid_tlps, _ = extract_tlp_tags(c.doc.frontmatter)
            eff_tlp = max(valid_tlps, key=tlp_rank) if valid_tlps else ceiling
            restricted = self.bundle_restricted or is_restricted_tlp(eff_tlp)

            degraded = dict(vres.degraded_layers.get(c.concept_id) or {})
            access_desc: dict[str, Any] | None = None
            gov_hint: dict[str, Any] | None = None
            policy_corrupted = False

            acc_rel = f".odkn/access/{c.concept_id}.access.json"
            if acc_rel in vres.file_bytes:
                try:
                    parsed_acc = json.loads(vres.file_bytes[acc_rel].decode("utf-8"))
                    if isinstance(parsed_acc, dict):
                        access_desc = parsed_acc
                except Exception:
                    degraded["access"] = "ODKN-E010"

            pol_rel = f".odkn/policy/{c.concept_id}.policy.json"
            if pol_rel in vres.file_bytes:
                try:
                    parsed_pol = json.loads(vres.file_bytes[pol_rel].decode("utf-8"))
                    if isinstance(parsed_pol, dict):
                        gov_hint = parsed_pol
                    else:
                        policy_corrupted = True
                except Exception:
                    policy_corrupted = True
                if policy_corrupted:
                    degraded.setdefault("policy", "ODKN-E009")

            if gov_hint is not None and not degraded.get("policy") and not policy_corrupted:
                guardrails = gov_hint.get("client_guardrails") or {}
                allow_llm = bool(guardrails.get("allow_external_llm_context", False)) if isinstance(guardrails, dict) else False
            else:
                allow_llm = tlp_rank(eff_tlp) < tlp_rank(TLP_GREEN)

            v_hashes: dict[str, str] = {}
            resolved_paths: dict[str, str] = {}
            if c.rel_path in vres.file_hashes:
                v_hashes[c.rel_path] = vres.file_hashes[c.rel_path]
            if acc_rel in vres.file_hashes:
                v_hashes[acc_rel] = vres.file_hashes[acc_rel]
            if pol_rel in vres.file_hashes:
                v_hashes[pol_rel] = vres.file_hashes[pol_rel]

            xodkn = c.doc.frontmatter.get("x-odkn")
            if isinstance(xodkn, dict):
                for sec in ("metadata", "contracts", "lineage", "relations", "distributions", "in_series"):
                    raw_s = xodkn.get(sec)
                    items = [raw_s] if isinstance(raw_s, dict) else (raw_s if isinstance(raw_s, list) else [])
                    for it in items:
                        if isinstance(it, dict) and isinstance(it.get("path"), str) and it["path"]:
                            decl_p = it["path"]
                            try:
                                norm_p = resolve_bundle_path(c.rel_path, decl_p)
                                resolved_paths[decl_p] = norm_p
                                if norm_p in vres.file_hashes:
                                    v_hashes[norm_p] = vres.file_hashes[norm_p]
                            except ValueError:
                                pass

            next_cache[c.concept_id] = _CachedConcept(
                entry=c,
                report=rep,
                access_report=vres.access_reports.get(c.concept_id),
                policy_report=vres.policy_reports.get(c.concept_id),
                access_descriptor=access_desc,
                governance_hint=gov_hint,
                degraded_layers=degraded,
                policy_corrupted=policy_corrupted,
                effective_tlp=eff_tlp,
                restricted=restricted,
                allow_external_llm=allow_llm,
                verified_hashes=v_hashes,
                resolved_local_paths=resolved_paths,
            )

        self._cache = next_cache

    def _bundle_fail_closed_reason(self) -> str:
        if self.index_sig_invalid:
            return "bundle rejected fail-closed: INDEX_SIG_INVALID"
        if self.snapshot_invalid:
            return "bundle rejected fail-closed: SNAPSHOT_INVALID"
        return ""

    def can_serve_concept(self, concept_id: str) -> tuple[bool, str]:
        bundle_err = self._bundle_fail_closed_reason()
        if bundle_err:
            return False, bundle_err
        item = self._cache.get(concept_id)
        if item is None:
            return False, f"concept {concept_id!r} not found"
        if not passes_min_trust(item.report, self.min_trust):
            return False, f"concept {concept_id!r} does not satisfy --min-trust {self.min_trust}"
        policy_degraded = item.degraded_layers.get("policy") in ("ODKN-E007", "ODKN-E009") or item.policy_corrupted
        if policy_degraded and (self.min_trust != "discovery" or item.restricted):
            return False, f"concept {concept_id!r} blocked fail-closed: policy layer degraded or unreadable"
        return True, ""

    def list_concepts(self) -> list[str]:
        return sorted(cid for cid in self._cache if self.can_serve_concept(cid)[0])

    def get_concept_body(self, concept_id: str) -> tuple[VerificationReport, str, _CachedConcept]:
        ok, reason = self.can_serve_concept(concept_id)
        if not ok:
            raise PermissionError(reason)
        item = self._cache[concept_id]
        return item.report, item.entry.doc.body, item

    def read_verified_asset(self, concept_id: str, rel_path: str, max_bytes: int = 10 << 20) -> bytes:
        """Read a bundle-relative local asset only after concept verification and in-memory SHA-256 check."""
        plan = self.verify_concept(concept_id)
        if not plan.ok:
            raise PermissionError(plan.error or f"concept {concept_id!r} is not verified")

        clean = posixpath.normpath(rel_path.lstrip("/"))
        if clean not in plan.verified_hashes:
            raise KeyError(f"asset {clean!r} is not in verified_hashes for concept {concept_id!r}")

        data = self.bundle.read_bytes(clean)
        if len(data) > max_bytes:
            raise ValueError(f"asset {clean!r} exceeds max_bytes ({len(data)} > {max_bytes})")

        expected_sha = plan.verified_hashes[clean].lower()
        actual_sha = sha256_hex(data).lower()
        if actual_sha != expected_sha:
            raise ValueError(f"asset {clean!r} sha256 mismatch (TOCTOU detected)")
        return data

    def verify_concept(self, concept_id: str) -> VerifyConceptResult:
        """Build a fail-closed Verified Execution Plan for concept_id."""
        bundle_err = self._bundle_fail_closed_reason()
        if bundle_err:
            return VerifyConceptResult(
                concept_id=concept_id,
                ok=False,
                bundle_tlp_ceiling=self.bundle_tlp_ceiling,
                restricted=True,
                allow_external_llm_context=False,
                bundle_findings=list(self.bundle_findings),
                snapshot_valid_end=self.snapshot_valid_end,
                error=bundle_err,
            )

        item = self._cache.get(concept_id)
        if item is None:
            return VerifyConceptResult(
                concept_id=concept_id,
                ok=False,
                bundle_tlp_ceiling=self.bundle_tlp_ceiling,
                restricted=self.bundle_restricted,
                allow_external_llm_context=not self.bundle_restricted,
                bundle_findings=list(self.bundle_findings),
                snapshot_valid_end=self.snapshot_valid_end,
                error=f"concept {concept_id!r} not found",
            )

        concept_ok, reason = self.can_serve_concept(concept_id)
        acc_out: dict[str, Any] | None = None
        pol_out: dict[str, Any] | None = None
        overall_ok = concept_ok
        err_msg = reason

        if concept_ok:
            if item.access_descriptor is not None:
                resources_list = item.access_descriptor.get("resources") or []
                has_cli = any(
                    isinstance(r, dict) and r.get("access_kind") == "cli-sandbox"
                    for r in resources_list
                )
                has_writable_ds = any(
                    isinstance(r, dict)
                    and r.get("access_kind") == "data-service"
                    and r.get("read_only") is False
                    for r in resources_list
                )
                if "policy" in item.degraded_layers or "access" in item.degraded_layers:
                    overall_ok = False
                    err_msg = err_msg or "access descriptor blocked fail-closed due to degraded layer"
                elif has_writable_ds and self.min_trust in ("", "discovery"):
                    overall_ok = False
                    err_msg = err_msg or "writable data-service blocked in discovery mode"
                elif not passes_descriptor_min_trust(item.access_report, self.min_trust, has_cli or has_writable_ds):
                    overall_ok = False
                    err_msg = err_msg or f"access descriptor does not satisfy --min-trust {self.min_trust}"
                else:
                    acc_out = item.access_descriptor

            if item.governance_hint is not None:
                if "policy" in item.degraded_layers or item.policy_corrupted:
                    overall_ok = False
                    err_msg = err_msg or "governance hint blocked fail-closed due to degraded policy"
                elif not passes_descriptor_min_trust(item.policy_report, self.min_trust, False):
                    overall_ok = False
                    err_msg = err_msg or f"governance hint does not satisfy --min-trust {self.min_trust}"
                else:
                    pol_out = item.governance_hint
            elif item.policy_corrupted:
                overall_ok = False
                err_msg = err_msg or "governance hint unreadable or corrupted JSON"

        return VerifyConceptResult(
            schema_version=SCHEMA_VERSION,
            odkn_version=ODKN_VERSION,
            ok=overall_ok,
            concept_id=concept_id,
            bundle_tlp_ceiling=self.bundle_tlp_ceiling,
            effective_tlp=item.effective_tlp,
            restricted=item.restricted,
            allow_external_llm_context=item.allow_external_llm,
            verified_hashes=dict(item.verified_hashes),
            resolved_local_paths=dict(item.resolved_local_paths),
            concept_report=item.report,
            access_report=item.access_report,
            policy_report=item.policy_report,
            access_descriptor=acc_out,
            governance_hint=pol_out,
            degraded_layers=dict(item.degraded_layers),
            bundle_findings=list(self.bundle_findings),
            snapshot_valid_end=self.snapshot_valid_end,
            error=err_msg,
        )

    def verify_all(self) -> list[VerifyConceptResult]:
        return [self.verify_concept(cid) for cid in sorted(self._cache.keys())]
