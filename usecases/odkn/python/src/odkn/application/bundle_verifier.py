"""Pure port-injected BundleVerifierCore shared across SDK, CLI, and MCP entrypoints."""

from __future__ import annotations

import json
import posixpath
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from ..domain.drift_rules import (
    DRIFT_DIST_ALLOWLIST,
    DRIFT_HEARTBEAT_MAX_BYTES,
    DRIFT_MAX_BYTES,
    DRIFT_SUMMARY_MAX_CHARS,
)
from ..domain.models import (
    ODKN_VERSION,
    SCHEMA_VERSION,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    BundleSizeLimitError,
    BundleVerifyResult,
    Finding,
    NodeTrustConfig,
    VerificationReport,
    VerifiedConceptView,
    VerifyConceptResult,
)
from ..domain.okf_rules import (
    VERIFIED_ASSET_DEFAULT_MAX_BYTES,
    extract_xodkn_local_paths,
    format_rfc3339_utc,
    sha256_hex,
)
from ..domain.ports import (
    FrontmatterParserFn,
    ProviderLookupPort,
    ReadableBundlePort,
    SchemaValidatorFn,
    SnapshotStateStorePort,
    VerifyOptions,
)
from ..domain.security import scan_ipi
from ..domain.tlp import (
    TLP_GREEN,
    TLP_RED,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    is_restricted_tlp,
    parse_tlp,
    tlp_rank,
)
from ..domain.trust_policy import passes_descriptor_min_trust, passes_min_trust
from .profile_bundle import validate_observed_profile_workflow
from .verify_bundle import verify_bundle_workflow


def _ingest_offline_drift(
    bundle: ReadableBundlePort,
    concept_id: str,
    *,
    concept_drift_schema: SchemaValidatorFn,
    observed_profile_schema: SchemaValidatorFn,
) -> tuple[str, dict[str, Any] | None, list[Finding]]:
    """Read and sanitize non-authoritative `.odkn/drift/<concept_id>.json` offline."""
    drift_rel = f".odkn/drift/{concept_id}.json"
    if not bundle.exists(drift_rel):
        return "unknown", None, []
    try:
        try:
            raw = bundle.read_bytes(drift_rel, max_bytes=DRIFT_MAX_BYTES)
        except BundleSizeLimitError:
            return "unknown", None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_TOO_LARGE",
                    severity=SEVERITY_WARNING,
                    concept_id=concept_id,
                    path=drift_rel,
                    message=f"drift file exceeds {DRIFT_MAX_BYTES} bytes",
                )
            ]

        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            return "unknown", None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_SCHEMA_INVALID",
                    severity=SEVERITY_WARNING,
                    concept_id=concept_id,
                    path=drift_rel,
                    message="drift document must be a JSON object",
                )
            ]

        doc_for_envelope = dict(doc)
        if isinstance(doc.get("distributions"), list):
            doc_for_envelope["distributions"] = [
                {k: v for k, v in d.items() if k != "observed_profile"} if isinstance(d, dict) else d
                for d in doc["distributions"]
            ]

        env_err = concept_drift_schema(doc_for_envelope)
        if env_err:
            return "unknown", None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_SCHEMA_INVALID",
                    severity=SEVERITY_WARNING,
                    concept_id=concept_id,
                    path=drift_rel,
                    message=f"conceptDrift schema error: {env_err}",
                )
            ]

        if doc.get("concept_id") != concept_id:
            return "unknown", None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_CONCEPT_MISMATCH",
                    severity=SEVERITY_WARNING,
                    concept_id=concept_id,
                    path=drift_rel,
                    message=f"drift concept_id {doc.get('concept_id')!r} != {concept_id!r}",
                )
            ]

        summary = doc.get("summary")
        if isinstance(summary, str):
            summary = summary[:DRIFT_SUMMARY_MAX_CHARS]
            if scan_ipi(summary):
                return "unknown", None, [
                    Finding(
                        code="ODKN-W014",
                        subcode="DRIFT_IPI_REJECTED",
                        severity=SEVERITY_WARNING,
                        concept_id=concept_id,
                        path=drift_rel,
                        message="IPI payload detected in drift summary",
                    )
                ]

        diags: list[Finding] = []
        clean_dists: list[dict[str, Any]] = []
        for dist in doc.get("distributions") or []:
            if not isinstance(dist, dict):
                continue
            for scan_field in ("target_ref", "etag"):
                val = dist.get(scan_field)
                if isinstance(val, str) and scan_ipi(val):
                    return "unknown", None, [
                        Finding(
                            code="ODKN-W014",
                            subcode="DRIFT_IPI_REJECTED",
                            severity=SEVERITY_WARNING,
                            concept_id=concept_id,
                            path=drift_rel,
                            message=f"IPI payload detected in drift distribution {scan_field}",
                        )
                    ]
            projected = {k: dist[k] for k in DRIFT_DIST_ALLOWLIST if k in dist and k != "observed_profile"}
            if "observed_profile" in dist:
                valid_prof, prof_diags = validate_observed_profile_workflow(
                    dist.get("observed_profile"),
                    drift_rel,
                    concept_id,
                    observed_profile_schema=observed_profile_schema,
                )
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
        return "unknown", None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_SCHEMA_INVALID",
                severity=SEVERITY_WARNING,
                concept_id=concept_id,
                path=drift_rel,
                message=f"drift parse error: {exc}",
            )
        ]


def _ingest_drift_heartbeat(
    bundle: ReadableBundlePort,
    *,
    heartbeat_schema: SchemaValidatorFn,
) -> tuple[str | None, str | None, list[Finding]]:
    """Ingest optional `.odkn/drift/_run.json` heartbeat (<= 16 KiB) with non-fatal ODKN-W014 diagnostics."""
    hb_rel = ".odkn/drift/_run.json"
    if not bundle.exists(hb_rel):
        return None, None, []
    try:
        try:
            raw = bundle.read_bytes(hb_rel, max_bytes=DRIFT_HEARTBEAT_MAX_BYTES)
        except BundleSizeLimitError:
            return None, None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_HEARTBEAT_INVALID",
                    severity=SEVERITY_WARNING,
                    path=hb_rel,
                    message=f"_run.json exceeds {DRIFT_HEARTBEAT_MAX_BYTES} bytes",
                )
            ]
        doc = json.loads(raw.decode("utf-8"))
        hb_err = heartbeat_schema(doc)
        if hb_err:
            return None, None, [
                Finding(
                    code="ODKN-W014",
                    subcode="DRIFT_HEARTBEAT_INVALID",
                    severity=SEVERITY_WARNING,
                    path=hb_rel,
                    message=f"runHeartbeat schema error: {hb_err}",
                )
            ]
        return str(doc.get("run_at") or ""), str(doc.get("git_main_sha") or ""), []
    except Exception as exc:
        return None, None, [
            Finding(
                code="ODKN-W014",
                subcode="DRIFT_HEARTBEAT_INVALID",
                severity=SEVERITY_WARNING,
                path=hb_rel,
                message=f"invalid _run.json heartbeat: {exc}",
            )
        ]


_ATTESTATION_ROLE_RANK: dict[str | None, int] = {
    "custodian": 0,
    "curator": 1,
    "observer": 2,
    None: 3,
}
_ENTITY_TYPE_RANK: dict[str, int] = {
    "institution": 0,
    "individual": 1,
    "automation": 2,
}


def _select_primary_signer(
    attributions: Sequence[Any],
    role_map: Mapping[tuple[str, str], str],
) -> tuple[str | None, str | None]:
    trusted = [a for a in attributions if a.trusted_by_node]
    candidates = trusted if trusted else [a for a in attributions if a.status == "valid"]
    if not candidates:
        return None, None

    def _norm_role(a: Any) -> str | None:
        raw = str(role_map.get((a.provider_id, a.subject_id), "")).strip().lower()
        return raw if raw in ("custodian", "curator", "observer") else None

    best = min(
        candidates,
        key=lambda a: (
            _ATTESTATION_ROLE_RANK[_norm_role(a)],
            _ENTITY_TYPE_RANK.get(str(a.entity_type).lower(), 3),
            str(a.subject_id),
            str(a.provider_id),
        ),
    )
    return _norm_role(best), str(best.subject_id)


class BundleVerifierCore:
    """Port-injected fail-closed verifier enforcing TLP, anti-oracle flags, and hash-pinned reads."""

    def __init__(
        self,
        bundle: ReadableBundlePort,
        *,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        now: datetime | None = None,
        provider_lookup: ProviderLookupPort,
        state_store: SnapshotStateStorePort,
        parse_document_fn: FrontmatterParserFn,
        concept_drift_schema: SchemaValidatorFn,
        heartbeat_schema: SchemaValidatorFn,
        observed_profile_schema: SchemaValidatorFn,
        reopen_bundle_fn: Callable[[], ReadableBundlePort] | None = None,
        precomputed_verify_result: BundleVerifyResult | None = None,
    ) -> None:
        self.bundle: ReadableBundlePort = bundle
        self.min_trust: str = min_trust or "discovery"
        self.node_config: NodeTrustConfig = node_config if node_config is not None else NodeTrustConfig()
        self._fixed_now = now
        self._provider_lookup = provider_lookup
        self._state_store = state_store
        self._parse_document_fn = parse_document_fn
        self._concept_drift_schema = concept_drift_schema
        self._heartbeat_schema = heartbeat_schema
        self._observed_profile_schema = observed_profile_schema
        self._reopen_bundle_fn = reopen_bundle_fn
        self._initial_verify_result: BundleVerifyResult | None = precomputed_verify_result

        self.bundle_tlp_ceiling: str = ""
        self.bundle_restricted: bool = False
        self.bundle_findings: list[Finding] = []
        self.index_invalid: bool = False
        self.index_sig_invalid: bool = False
        self.snapshot_invalid: bool = False
        self.snapshot_valid_end: str | None = None
        self.drift_heartbeat_at: str | None = None
        self.drift_git_main_sha: str | None = None
        self.has_restricted_concepts: bool = False
        self.has_unreadable_concepts: bool = False
        self._cache: dict[str, VerifiedConceptView] = {}
        self.reload()

    def reload(self) -> None:
        if self._initial_verify_result is not None:
            vres = self._initial_verify_result
            self._initial_verify_result = None
        else:
            if self._reopen_bundle_fn is not None:
                self.bundle = self._reopen_bundle_fn()
            now = (self._fixed_now or datetime.now(UTC)).astimezone(UTC)
            vres = verify_bundle_workflow(
                self.bundle,
                VerifyOptions(
                    node_config=self.node_config,
                    min_trust=self.min_trust,
                    now=now,
                ),
                parse_document_fn=self._parse_document_fn,
                provider_lookup=self._provider_lookup,
                state_store=self._state_store,
            )
        self.has_unreadable_concepts = bool(vres.has_unreadable_concepts)
        self.bundle_findings = list(vres.bundle_findings)
        self.index_sig_invalid = (".odkn/attestations/index.sig.json" in vres.oversize_paths) or any(
            bf.subcode == "INDEX_SIG_INVALID" and bf.severity == SEVERITY_ERROR for bf in self.bundle_findings
        )
        self.snapshot_invalid = vres.snapshot_invalid
        self.snapshot_valid_end = (
            format_rfc3339_utc(vres.snapshot_valid_end) if vres.snapshot_valid_end is not None else None
        )

        hb_at, hb_sha, hb_diags = _ingest_drift_heartbeat(self.bundle, heartbeat_schema=self._heartbeat_schema)
        self.drift_heartbeat_at = hb_at
        self.drift_git_main_sha = hb_sha
        if hb_diags:
            self.bundle_findings.extend(hb_diags)

        ceiling = ""
        self.index_invalid = "index.md" in vres.oversize_paths
        idx_raw = vres.file_bytes.get("index.md")
        if idx_raw is not None:
            try:
                idx_doc = self._parse_document_fn(idx_raw)
            except Exception as exc:
                self.index_invalid = True
                self.bundle_findings.append(
                    Finding(
                        code="ODKN-E001",
                        severity=SEVERITY_ERROR,
                        path="index.md",
                        message=f"invalid index.md frontmatter: {exc}",
                    )
                )
            else:
                raw_c, present = extract_bundle_tlp_ceiling(idx_doc.frontmatter)
                if present:
                    canon, is_exact, ok = parse_tlp(raw_c)
                    if not ok or not is_exact:
                        self.index_invalid = True
                        self.bundle_findings.append(
                            Finding(
                                code="ODKN-E011",
                                subcode="TLP_TAG_INVALID",
                                severity=SEVERITY_ERROR,
                                path="index.md",
                                message=f"invalid x-odkn.tlp_ceiling {raw_c!r}",
                            )
                        )
                    elif canon == str(TLP_RED):
                        self.index_invalid = True
                        self.bundle_findings.append(
                            Finding(
                                code="ODKN-E011",
                                subcode="TLP_RED_IN_GIT",
                                severity=SEVERITY_ERROR,
                                path="index.md",
                                message="x-odkn.tlp_ceiling TLP:RED is forbidden in bundles",
                            )
                        )
                    else:
                        ceiling = canon

        self.bundle_tlp_ceiling = ceiling
        self.bundle_restricted = is_restricted_tlp(ceiling)

        has_restricted = bool(vres.has_unreadable_concepts or self.index_invalid or self.bundle_restricted)
        next_cache: dict[str, VerifiedConceptView] = {}

        for cid in sorted(vres.concepts.keys()):
            c = vres.concepts[cid]
            rep = vres.reports.get(c.concept_id)
            if rep is None:
                continue

            drift_status, observed, drift_diags = _ingest_offline_drift(
                self.bundle,
                c.concept_id,
                concept_drift_schema=self._concept_drift_schema,
                observed_profile_schema=self._observed_profile_schema,
            )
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
            if acc_rel in vres.oversize_paths:
                degraded.setdefault("access", "ODKN-E007")
            elif acc_rel in vres.file_bytes:
                try:
                    parsed_acc = json.loads(vres.file_bytes[acc_rel].decode("utf-8"))
                    if isinstance(parsed_acc, dict):
                        access_desc = parsed_acc
                    else:
                        degraded["access"] = "ODKN-E010"
                except Exception:
                    degraded["access"] = "ODKN-E010"

            pol_rel = f".odkn/policy/{c.concept_id}.policy.json"
            if pol_rel in vres.oversize_paths:
                policy_corrupted = True
                degraded.setdefault("policy", "ODKN-E007")
            elif pol_rel in vres.file_bytes:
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

            tier_hint = str((gov_hint or {}).get("access_tier_hint") or "") if isinstance(gov_hint, dict) else ""
            if restricted or policy_corrupted or tier_hint in ("L2", "L3"):
                has_restricted = True

            if tlp_rank(eff_tlp) >= tlp_rank(TLP_GREEN) or tier_hint in ("L2", "L3"):
                allow_llm = False
            elif gov_hint is not None and not degraded.get("policy") and not policy_corrupted:
                guardrails = gov_hint.get("client_guardrails") or {}
                allow_llm = (
                    bool(guardrails.get("allow_external_llm_context", False))
                    if isinstance(guardrails, dict)
                    else False
                )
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

            for decl_p, norm_p in extract_xodkn_local_paths(
                c.rel_path, c.doc.frontmatter, include_superseded_by=False
            ):
                resolved_paths[decl_p] = norm_p
                if norm_p in vres.file_hashes:
                    v_hashes[norm_p] = vres.file_hashes[norm_p]

            primary_role, primary_subject = _select_primary_signer(
                rep.verified_attributions,
                vres.concept_attestation_roles.get(c.concept_id, {}),
            )

            next_cache[c.concept_id] = VerifiedConceptView(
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
                allow_external_llm_context=allow_llm,
                verified_hashes=v_hashes,
                resolved_local_paths=resolved_paths,
                primary_signer_role=primary_role,
                primary_signer_subject=primary_subject,
            )

        self._cache = next_cache
        self.has_restricted_concepts = has_restricted

    def _bundle_fail_closed_reason(self) -> str:
        if self.index_sig_invalid:
            return "bundle rejected fail-closed: INDEX_SIG_INVALID"
        if self.snapshot_invalid:
            return "bundle rejected fail-closed: SNAPSHOT_INVALID"
        if self.index_invalid:
            return "bundle rejected fail-closed: INDEX_INVALID"
        return ""

    @property
    def bundle_fail_closed_reason(self) -> str:
        """Public fail-closed reason when bundle index or snapshot integrity failed."""
        return self._bundle_fail_closed_reason()

    def list_all_entries(self) -> list[VerifiedConceptView]:
        """Return all verified concept entries sorted by concept_id (including non-servable ones)."""
        return [self._cache[cid] for cid in sorted(self._cache)]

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

    def list_servable_entries(self) -> list[VerifiedConceptView]:
        """Return sorted VerifiedConceptView entries satisfying `can_serve_concept`."""
        return [self._cache[cid] for cid in self.list_concepts()]

    def get_concept_body(self, concept_id: str) -> tuple[VerificationReport, str, VerifiedConceptView]:
        ok, reason = self.can_serve_concept(concept_id)
        if not ok:
            raise PermissionError(reason)
        item = self._cache[concept_id]
        return item.report, item.entry.doc.body, item

    def read_verified_asset(
        self,
        concept_id: str,
        rel_path: str,
        max_bytes: int = VERIFIED_ASSET_DEFAULT_MAX_BYTES,
    ) -> bytes:
        """Read a bundle-relative local asset only after concept verification and SHA-256 check."""
        plan = self.verify_concept(concept_id)
        if not plan.ok:
            raise PermissionError(plan.error or f"concept {concept_id!r} is not verified")

        clean = posixpath.normpath(rel_path.lstrip("/"))
        if clean not in plan.verified_hashes:
            raise KeyError(f"asset {clean!r} is not in verified_hashes for concept {concept_id!r}")

        try:
            data = self.bundle.read_bytes(clean, max_bytes=max_bytes)
        except BundleSizeLimitError as exc:
            raise ValueError(f"asset {clean!r} exceeds max_bytes ({max_bytes}): {exc}") from exc

        expected_sha = plan.verified_hashes[clean].lower()
        actual_sha = sha256_hex(data).lower()
        if actual_sha != expected_sha:
            raise ValueError(f"asset {clean!r} sha256 mismatch (TOCTOU detected)")
        return data

    def verify_concept(self, concept_id: str) -> VerifyConceptResult:
        """Build a fail-closed Verified Execution Plan for `concept_id`."""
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
                    isinstance(r, dict) and r.get("access_kind") == "cli-sandbox" for r in resources_list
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
                elif not passes_descriptor_min_trust(
                    item.access_report, self.min_trust, has_cli or has_writable_ds
                ):
                    overall_ok = False
                    err_msg = err_msg or f"access descriptor does not satisfy --min-trust {self.min_trust}"
                else:
                    acc_out = item.access_descriptor
            elif "access" in item.degraded_layers:
                overall_ok = False
                err_msg = err_msg or "access descriptor blocked fail-closed due to degraded access layer"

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
            allow_external_llm_context=item.allow_external_llm_context,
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
