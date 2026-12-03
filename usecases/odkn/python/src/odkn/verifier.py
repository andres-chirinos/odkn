"""Unified fail-closed BundleVerifier shared by the Python SDK, `odkn verify`, and `odkn mcp`."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .attestation import VerifyOptions, verify_bundle_fs
from .models import (
    ODKN_VERSION,
    SCHEMA_VERSION,
    SEVERITY_ERROR,
    Finding,
    NodeTrustConfig,
    VerificationReport,
    VerifyConceptResult,
)
from .okf import BundleFS, ConceptEntry, parse_document, resolve_bundle_path, walk_concepts
from .packager import open_bundle
from .tlp import (
    TLP_GREEN,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    is_restricted_tlp,
    parse_tlp,
    tlp_rank,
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
    ) -> None:
        self._source = bundle_path
        self.min_trust = min_trust or "discovery"
        self.node_config = node_config or NodeTrustConfig()
        self._fixed_now = now
        self.bundle: BundleFS = bundle_path if isinstance(bundle_path, BundleFS) else open_bundle(bundle_path)

        self.bundle_tlp_ceiling: str = ""
        self.bundle_restricted: bool = False
        self.bundle_findings: list[Finding] = []
        self.index_sig_invalid: bool = False
        self._cache: dict[str, _CachedConcept] = {}
        self.reload()

    def reload(self) -> None:
        if not isinstance(self._source, BundleFS):
            self.bundle = open_bundle(self._source)

        now = self._fixed_now or datetime.now(UTC)
        vres = verify_bundle_fs(
            self.bundle,
            VerifyOptions(node_config=self.node_config, min_trust=self.min_trust, now=now),
        )
        self.bundle_findings = list(vres.bundle_findings)
        self.index_sig_invalid = any(
            bf.subcode == "INDEX_SIG_INVALID" and bf.severity == SEVERITY_ERROR
            for bf in self.bundle_findings
        )

        ceiling = ""
        if self.bundle.exists("index.md"):
            try:
                idx_doc = parse_document(self.bundle.read_bytes("index.md"))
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
        for c in walk_concepts(self.bundle):
            rep = vres.reports.get(c.concept_id)
            if rep is None:
                continue

            valid_tlps, _ = extract_tlp_tags(c.doc.frontmatter)
            eff_tlp = max(valid_tlps, key=tlp_rank) if valid_tlps else ceiling
            restricted = self.bundle_restricted or is_restricted_tlp(eff_tlp)

            degraded = dict(vres.degraded_layers.get(c.concept_id) or {})
            access_desc: dict[str, Any] | None = None
            gov_hint: dict[str, Any] | None = None
            policy_corrupted = False

            acc_rel = f".odkn/access/{c.concept_id}.access.json"
            if self.bundle.exists(acc_rel):
                try:
                    parsed_acc = json.loads(self.bundle.read_bytes(acc_rel).decode("utf-8"))
                    if isinstance(parsed_acc, dict):
                        access_desc = parsed_acc
                except Exception:
                    degraded["access"] = "ODKN-E010"

            pol_rel = f".odkn/policy/{c.concept_id}.policy.json"
            if self.bundle.exists(pol_rel):
                try:
                    parsed_pol = json.loads(self.bundle.read_bytes(pol_rel).decode("utf-8"))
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

            # Collect verified hashes and resolved local paths from the single-read pass.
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

    def can_serve_concept(self, concept_id: str) -> tuple[bool, str]:
        if self.index_sig_invalid:
            return False, "bundle rejected fail-closed: INDEX_SIG_INVALID"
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

    def verify_concept(self, concept_id: str) -> VerifyConceptResult:
        """Build a fail-closed Verified Execution Plan for concept_id."""
        if self.index_sig_invalid:
            return VerifyConceptResult(
                concept_id=concept_id,
                ok=False,
                bundle_tlp_ceiling=self.bundle_tlp_ceiling,
                restricted=True,
                allow_external_llm_context=False,
                bundle_findings=list(self.bundle_findings),
                error="bundle rejected fail-closed: INDEX_SIG_INVALID",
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
                error=f"concept {concept_id!r} not found",
            )

        concept_ok, reason = self.can_serve_concept(concept_id)
        acc_out: dict[str, Any] | None = None
        pol_out: dict[str, Any] | None = None
        overall_ok = concept_ok
        err_msg = reason

        if concept_ok:
            if item.access_descriptor is not None:
                has_cli = any(
                    isinstance(r, dict) and r.get("access_kind") == "cli-sandbox"
                    for r in (item.access_descriptor.get("resources") or [])
                )
                if "policy" in item.degraded_layers or "access" in item.degraded_layers:
                    overall_ok = False
                    err_msg = err_msg or "access descriptor blocked fail-closed due to degraded layer"
                elif not passes_descriptor_min_trust(item.access_report, self.min_trust, has_cli):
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
            error=err_msg,
        )

    def verify_all(self) -> list[VerifyConceptResult]:
        return [self.verify_concept(cid) for cid in sorted(self._cache.keys())]
