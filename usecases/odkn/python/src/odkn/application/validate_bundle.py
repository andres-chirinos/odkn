"""Port-injected structural Layer 1/2/3 bundle validation and single-pass verification workflows."""

from __future__ import annotations

import json
import posixpath
from collections.abc import Callable, Mapping
from datetime import date, datetime
from typing import Any

from ..domain.drift_rules import is_temporal_order_valid, is_valid_wgs84_bbox
from ..domain.memory_bundle import OverlayBundle
from ..domain.models import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    WRAPPER_PROVENANCE_OFFICIAL,
    WRAPPER_PROVENANCE_THIRD_PARTY,
    BundleSizeLimitError,
    BundleVerifyResult,
    ConceptEntry,
    Finding,
    ValidationOptions,
    sort_findings,
)
from ..domain.okf_rules import (
    CONTROL_PLANE_MAX_BYTES,
    DATA_CONTRACT_PREFIXES,
    DEFAULT_TYPE_CATEGORY,
    DEPRECATED_ASSET_MAX_BYTES,
    RECOMMENDED_PROV,
    RECOMMENDED_SKOS,
    SERVICE_CONTRACT_PREFIXES,
    extract_xodkn_local_paths,
    is_concept_frontmatter,
    is_reserved_nav_path,
    resolve_bundle_path,
    sha256_hex,
)
from ..domain.ports import (
    ContractAdapterRegistry,
    ContractParserFn,
    FrontmatterParserFn,
    ProviderLookupPort,
    ReadableBundlePort,
    SchemaValidatorFn,
    SnapshotStateStorePort,
    VerifyOptions,
)
from ..domain.security import (
    DISALLOWED_CURIE_SCHEMES,
    FORBIDDEN_CLI_KEYS,
    FORBIDDEN_CLI_SHELL_RE,
    OCI_DIGEST_RE,
    REDISTRIBUTABLE_SPDX,
    scan_ipi,
    scan_pii,
)
from ..domain.tlp import (
    TLP_AMBER,
    TLP_CLEAR,
    TLP_GREEN,
    TLP_RED,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    parse_tlp,
    tlp_rank,
)
from .crosswalk_service import validate_crosswalks_workflow
from .verify_bundle import verify_bundle_workflow


def walk_concepts_workflow(
    bundle: ReadableBundlePort,
    *,
    parse_document_fn: FrontmatterParserFn,
    allow_typed_subdir_index: bool = False,
) -> list[ConceptEntry]:
    """Discover OKF concept .md files, excluding reserved navigation files and dot-prefixed paths."""
    entries: list[ConceptEntry] = []
    for rel in bundle.list_files():
        if not rel.endswith(".md"):
            continue
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts):
            continue
        if is_reserved_nav_path(rel, allow_typed_subdir_index=allow_typed_subdir_index):
            continue
        raw = bundle.read_bytes(rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
        doc = parse_document_fn(raw)
        if not is_concept_frontmatter(doc.frontmatter):
            continue
        concept_id = rel[:-3]
        entries.append(ConceptEntry(concept_id=concept_id, rel_path=rel, raw=raw, doc=doc))
    entries.sort(key=lambda e: e.concept_id)
    return entries


def walk_navigation_files_workflow(bundle: ReadableBundlePort) -> list[str]:
    """Return sorted bundle-relative paths of all **/index.md and **/log.md files excluding dotdirs."""
    nav_files: list[str] = []
    for rel in bundle.list_files():
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts):
            continue
        if parts[-1] in ("index.md", "log.md"):
            nav_files.append(rel)
    nav_files.sort()
    return nav_files


def _normalize_yaml_value(val: Any) -> Any:
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, dict):
        return {k: _normalize_yaml_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_normalize_yaml_value(v) for v in val]
    return val


def _normalize_frontmatter(fm: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in fm.items():
        if v is None or v == "" or (isinstance(v, list) and len(v) == 0):
            continue
        out[k] = _normalize_yaml_value(v)
    return out


def _as_list(val: Any) -> list[dict[str, Any]]:
    if isinstance(val, dict):
        return [val]
    if isinstance(val, list):
        return [x for x in val if isinstance(x, dict)]
    return []


def _resolve_category(fm: Mapping[str, Any], xodkn: Mapping[str, Any], type_map: Mapping[str, str]) -> str:
    cls = xodkn.get("class")
    if isinstance(cls, str) and cls:
        return cls
    typ = fm.get("type")
    if isinstance(typ, str) and typ:
        low = typ.lower()
        if low in type_map:
            return type_map[low]
        if low in DEFAULT_TYPE_CATEGORY:
            return DEFAULT_TYPE_CATEGORY[low]
    return "generic"


def _validate_ref(ref: str, prefixes: Mapping[str, str]) -> str:
    if ref.startswith(("https://", "http://")):
        return ""
    if ":" not in ref:
        return "must be http(s):// URI or declared CURIE"
    prefix = ref.split(":", 1)[0]
    if prefix in DISALLOWED_CURIE_SCHEMES:
        return f"disallowed URI scheme {prefix!r}"
    if prefix not in prefixes:
        return f"undeclared CURIE prefix {prefix!r}"
    return ""


def _read_control_bytes_for_validation(
    bundle: ReadableBundlePort,
    rel_path: str,
    findings: list[Finding],
    *,
    concept_id: str = "",
) -> bytes | None:
    rejected = getattr(bundle, "rejected_paths", frozenset())
    try:
        return bundle.read_bytes(rel_path, max_bytes=CONTROL_PLANE_MAX_BYTES)
    except BundleSizeLimitError:
        if rel_path not in rejected:
            findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="CONTROL_PLANE_TOO_LARGE",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=rel_path,
                    message=f"control-plane file exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
                )
            )
        return None


def _validate_deprecated_raw(concept_id: str, resolved: str, data: bytes, license_id: str) -> list[Finding]:
    findings: list[Finding] = []
    if license_id not in REDISTRIBUTABLE_SPDX:
        findings.append(
            Finding(
                code="ODKN-E006",
                subcode="DEPRECATED_LICENSE_NOT_REDISTRIBUTABLE",
                severity=SEVERITY_ERROR,
                concept_id=concept_id,
                path=resolved,
                message=f"archived raw distribution requires redistributable SPDX license, got {license_id!r}",
            )
        )
    if len(data) > DEPRECATED_ASSET_MAX_BYTES:
        findings.append(
            Finding(
                code="ODKN-E006",
                subcode="DEPRECATED_RAW_TOO_LARGE",
                severity=SEVERITY_ERROR,
                concept_id=concept_id,
                path=resolved,
                message=f"archived raw distribution exceeds 10 MiB ({len(data)} bytes)",
            )
        )
    text = data.decode("utf-8", errors="replace")
    if reason := scan_ipi(text):
        findings.append(
            Finding(
                code="ODKN-E006",
                subcode="DEPRECATED_RAW_IPI",
                severity=SEVERITY_ERROR,
                concept_id=concept_id,
                path=resolved,
                message=reason,
            )
        )
    if reason := scan_pii(text):
        findings.append(
            Finding(
                code="ODKN-E006",
                subcode="DEPRECATED_RAW_PII",
                severity=SEVERITY_ERROR,
                concept_id=concept_id,
                path=resolved,
                message=reason,
            )
        )
    return findings


def _validate_concept(
    bundle: ReadableBundlePort,
    c: ConceptEntry,
    fm_schema: SchemaValidatorFn,
    prefixes: Mapping[str, str],
    type_map: Mapping[str, str],
    bundle_license: str,
) -> list[Finding]:
    findings: list[Finding] = []
    fm = c.doc.frontmatter

    ipi_reason = scan_ipi(c.raw.decode("utf-8", errors="replace"))
    if ipi_reason:
        findings.append(
            Finding(
                code="ODKN-W006",
                subcode="IPI_DETECTED",
                severity=SEVERITY_WARNING,
                concept_id=c.concept_id,
                path=c.rel_path,
                message=ipi_reason,
            )
        )

    for warn in c.doc.ambiguous_yaml11_keys:
        findings.append(
            Finding(
                code="ODKN-W007",
                subcode="YAML_11_AMBIGUOUS_SCALAR",
                severity=SEVERITY_WARNING,
                concept_id=c.concept_id,
                path=c.rel_path,
                message=warn,
            )
        )

    raw_x = fm.get("x-odkn")
    if raw_x is None:
        return findings
    if not isinstance(raw_x, dict):
        findings.append(
            Finding(
                code="ODKN-E001",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=c.rel_path,
                message="x-odkn must be a YAML mapping",
            )
        )
        return findings
    xodkn = raw_x

    if xodkn.get("drift") is not None:
        findings.append(
            Finding(
                code="ODKN-W007",
                subcode="LEGACY_INLINE_DRIFT",
                severity=SEVERITY_WARNING,
                concept_id=c.concept_id,
                path=c.rel_path,
                message="inline x-odkn.drift is deprecated in v0.3; move drift state to refs/heads/odkn-drift",
            )
        )

    err_msg = fm_schema(_normalize_frontmatter(fm))
    if err_msg:
        findings.append(
            Finding(
                code="ODKN-E002",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=c.rel_path,
                message=f"schema validation failed: {err_msg}",
            )
        )

    category = _resolve_category(fm, xodkn, type_map)
    is_deprecated = fm.get("status") == "deprecated"

    concept_license = bundle_license
    for entry in _as_list(xodkn.get("metadata")):
        if isinstance(entry.get("license"), str) and entry["license"]:
            concept_license = entry["license"]
            break

    contracts = _as_list(xodkn.get("contracts"))
    if contracts and category in ("generic", "metric", "computation"):
        findings.append(
            Finding(
                code="ODKN-W001",
                severity=SEVERITY_WARNING,
                concept_id=c.concept_id,
                path=c.rel_path,
                message=f"contracts present on category {category!r}",
            )
        )
    for ctr in contracts:
        std = str(ctr.get("standard") or "")
        if category == "data" and not std.startswith(DATA_CONTRACT_PREFIXES):
            findings.append(
                Finding(
                    code="ODKN-W003",
                    severity=SEVERITY_WARNING,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"contract standard {std!r} incompatible with category data",
                )
            )
        if category == "service" and not std.startswith(SERVICE_CONTRACT_PREFIXES):
            findings.append(
                Finding(
                    code="ODKN-W003",
                    severity=SEVERITY_WARNING,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"contract standard {std!r} incompatible with category service",
                )
            )

    lineage = _as_list(xodkn.get("lineage"))
    if lineage and category == "generic":
        findings.append(
            Finding(
                code="ODKN-W002",
                severity=SEVERITY_WARNING,
                concept_id=c.concept_id,
                path=c.rel_path,
                message="lineage present on category generic",
            )
        )
    for lin in lineage:
        rel_pred = lin.get("relation")
        if isinstance(rel_pred, str) and rel_pred and rel_pred not in RECOMMENDED_PROV:
            findings.append(
                Finding(
                    code="ODKN-W004",
                    severity=SEVERITY_WARNING,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"non-standard PROV relation {rel_pred!r}",
                )
            )

    relations = _as_list(xodkn.get("relations"))
    for rel_item in relations:
        pred = rel_item.get("predicate")
        if isinstance(pred, str) and pred and pred not in RECOMMENDED_SKOS:
            findings.append(
                Finding(
                    code="ODKN-W004",
                    severity=SEVERITY_WARNING,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"non-standard SKOS predicate {pred!r}",
                )
            )

    coverage = xodkn.get("coverage")
    if isinstance(coverage, dict):
        bbox = coverage.get("spatial_bbox")
        if (
            isinstance(bbox, list)
            and len(bbox) == 4
            and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in bbox)
            and not is_valid_wgs84_bbox(bbox)
        ):
            findings.append(
                Finding(
                    code="ODKN-E002",
                    subcode="COVERAGE_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"invalid WGS84 RFC 7946 spatial_bbox {bbox!r} (expected -180..180, -90..90, south <= north)",
                )
            )
        temporal = coverage.get("temporal")
        if isinstance(temporal, dict) and temporal.get("start") and temporal.get("end"):
            if not is_temporal_order_valid(temporal.get("start"), temporal.get("end")):
                findings.append(
                    Finding(
                        code="ODKN-E002",
                        subcode="COVERAGE_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=c.rel_path,
                        message=f"coverage temporal start {temporal.get('start')!r} is after end {temporal.get('end')!r}",
                    )
                )

    def check_entries(
        section: str, entries: list[dict[str, Any]], require_hash_on_dual: bool, deprecated_err: bool
    ) -> None:
        for entry in entries:
            p_val = str(entry.get("path") or "")
            r_val = str(entry.get("ref") or "")
            h_val = str(entry.get("sha256") or "")
            if not p_val and not r_val:
                findings.append(
                    Finding(
                        code="ODKN-E002",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=c.rel_path,
                        message=f"{section} entry missing both path and ref",
                    )
                )
                continue
            if r_val:
                ref_err = _validate_ref(r_val, prefixes)
                if ref_err:
                    findings.append(
                        Finding(
                            code="ODKN-E004",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=c.rel_path,
                            message=f"{section} ref {r_val!r}: {ref_err}",
                        )
                    )
            if is_deprecated and r_val and (not p_val or (require_hash_on_dual and not h_val)):
                if deprecated_err:
                    findings.append(
                        Finding(
                            code="ODKN-E006",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=c.rel_path,
                            message=f"deprecated concept {section} entry with ref requires local path and sha256",
                        )
                    )
                elif section in ("relations", "lineage"):
                    findings.append(
                        Finding(
                            code="ODKN-W005",
                            severity=SEVERITY_WARNING,
                            concept_id=c.concept_id,
                            path=c.rel_path,
                            message=f"deprecated concept {section} entry uses ref without local path",
                        )
                    )
            if p_val:
                try:
                    resolved = resolve_bundle_path(c.rel_path, p_val)
                except ValueError as exc:
                    findings.append(
                        Finding(
                            code="ODKN-E003",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=c.rel_path,
                            message=f"{section} path {p_val!r}: {exc}",
                        )
                    )
                    continue

                if is_deprecated and section == "distributions":
                    if license_id_missing := (concept_license not in REDISTRIBUTABLE_SPDX):
                        _ = license_id_missing
                    try:
                        dep_data = bundle.read_bytes(resolved, max_bytes=DEPRECATED_ASSET_MAX_BYTES)
                    except FileNotFoundError as exc:
                        findings.append(
                            Finding(
                                code="ODKN-E003",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=c.rel_path,
                                message=f"{section} path {p_val!r} not readable: {exc}",
                            )
                        )
                        continue
                    except BundleSizeLimitError as exc:
                        if concept_license not in REDISTRIBUTABLE_SPDX:
                            findings.append(
                                Finding(
                                    code="ODKN-E006",
                                    subcode="DEPRECATED_LICENSE_NOT_REDISTRIBUTABLE",
                                    severity=SEVERITY_ERROR,
                                    concept_id=c.concept_id,
                                    path=resolved,
                                    message=f"archived raw distribution requires redistributable SPDX license, got {concept_license!r}",
                                )
                            )
                        findings.append(
                            Finding(
                                code="ODKN-E006",
                                subcode="DEPRECATED_RAW_TOO_LARGE",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=resolved,
                                message=f"archived raw distribution exceeds 10 MiB: {exc}",
                            )
                        )
                        if require_hash_on_dual and r_val and not h_val:
                            findings.append(
                                Finding(
                                    code="ODKN-E005",
                                    severity=SEVERITY_ERROR,
                                    concept_id=c.concept_id,
                                    path=c.rel_path,
                                    message=f"{section} entry with both path and ref requires sha256",
                                )
                            )
                        if h_val:
                            actual_stream = bundle.sha256_file(resolved)
                            if actual_stream.lower() != h_val.lower():
                                findings.append(
                                    Finding(
                                        code="ODKN-E005",
                                        severity=SEVERITY_ERROR,
                                        concept_id=c.concept_id,
                                        path=resolved,
                                        message=f"sha256 mismatch for {resolved}: expected {h_val}, got {actual_stream}",
                                    )
                                )
                        continue

                    if require_hash_on_dual and r_val and not h_val:
                        findings.append(
                            Finding(
                                code="ODKN-E005",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=c.rel_path,
                                message=f"{section} entry with both path and ref requires sha256",
                            )
                        )
                    if h_val:
                        actual = sha256_hex(dep_data)
                        if actual.lower() != h_val.lower():
                            findings.append(
                                Finding(
                                    code="ODKN-E005",
                                    severity=SEVERITY_ERROR,
                                    concept_id=c.concept_id,
                                    path=resolved,
                                    message=f"sha256 mismatch for {resolved}: expected {h_val}, got {actual}",
                                )
                            )
                    findings.extend(_validate_deprecated_raw(c.concept_id, resolved, dep_data, concept_license))
                else:
                    try:
                        actual_sha = bundle.sha256_file(resolved)
                    except FileNotFoundError as exc:
                        findings.append(
                            Finding(
                                code="ODKN-E003",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=c.rel_path,
                                message=f"{section} path {p_val!r} not readable: {exc}",
                            )
                        )
                        continue
                    if require_hash_on_dual and r_val and not h_val:
                        findings.append(
                            Finding(
                                code="ODKN-E005",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=c.rel_path,
                                message=f"{section} entry with both path and ref requires sha256",
                            )
                        )
                    if h_val and actual_sha.lower() != h_val.lower():
                        findings.append(
                            Finding(
                                code="ODKN-E005",
                                severity=SEVERITY_ERROR,
                                concept_id=c.concept_id,
                                path=resolved,
                                message=f"sha256 mismatch for {resolved}: expected {h_val}, got {actual_sha}",
                            )
                        )

    check_entries("metadata", _as_list(xodkn.get("metadata")), True, True)
    check_entries("contracts", contracts, True, True)
    check_entries("lineage", lineage, False, False)
    check_entries("relations", relations, False, False)
    check_entries("distributions", _as_list(xodkn.get("distributions")), False, False)
    check_entries("in_series", _as_list(xodkn.get("in_series")), False, False)
    return findings


def _validate_tlp_and_visibility(
    idx_fm: Mapping[str, Any] | None,
    concepts: list[ConceptEntry],
) -> tuple[str, dict[str, str], list[Finding]]:
    findings: list[Finding] = []
    bundle_ceiling = ""
    concept_tlp_by_id: dict[str, str] = {}
    concept_tlp_by_path: dict[str, str] = {}

    raw_ceiling, present = extract_bundle_tlp_ceiling(idx_fm)
    if present:
        if raw_ceiling == str(TLP_RED):
            findings.append(
                Finding(
                    code="ODKN-E011",
                    subcode="TLP_RED_IN_GIT",
                    severity=SEVERITY_ERROR,
                    path="index.md",
                    message="TLP:RED MUST NOT be published in an ODKN Git repository (x-odkn.tlp_ceiling)",
                )
            )
        else:
            canon, _, ok = parse_tlp(raw_ceiling)
            if ok:
                bundle_ceiling = canon
            else:
                findings.append(
                    Finding(
                        code="ODKN-E011",
                        subcode="TLP_TAG_INVALID",
                        severity=SEVERITY_ERROR,
                        path="index.md",
                        message=f"invalid x-odkn.tlp_ceiling {raw_ceiling!r}",
                    )
                )

    ceiling_rank = tlp_rank(bundle_ceiling)
    for c in concepts:
        fm = c.doc.frontmatter
        valid, invalid = extract_tlp_tags(fm)
        for inv in invalid:
            findings.append(
                Finding(
                    code="ODKN-E011",
                    subcode="TLP_TAG_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"invalid TLP tag {inv!r}; use uppercase FIRST TLP 2.0 labels",
                )
            )

        has_red = str(TLP_RED) in valid
        if has_red:
            findings.append(
                Finding(
                    code="ODKN-E011",
                    subcode="TLP_RED_IN_GIT",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message="TLP:RED MUST NOT be published in an ODKN Git repository",
                )
            )
        if len(valid) > 1:
            findings.append(
                Finding(
                    code="ODKN-E011",
                    subcode="TLP_MULTIPLE_TAGS",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"concept declares multiple TLP tags ({', '.join(valid)})",
                )
            )
        if ceiling_rank > 0:
            for t in valid:
                if t != str(TLP_RED) and tlp_rank(t) > ceiling_rank:
                    findings.append(
                        Finding(
                            code="ODKN-E011",
                            subcode="TLP_CEILING_EXCEEDED",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=c.rel_path,
                            message=f"concept tag {t} exceeds bundle x-odkn.tlp_ceiling {bundle_ceiling}",
                        )
                    )
                    break

        effective = max(valid, key=tlp_rank) if valid else bundle_ceiling
        if effective:
            concept_tlp_by_id[c.concept_id] = effective
            concept_tlp_by_path[c.rel_path] = effective

        if fm.get("hidden") is True:
            findings.append(
                Finding(
                    code="ODKN-W013",
                    subcode="INLINE_HIDDEN_FLAG",
                    severity=SEVERITY_WARNING,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message="frontmatter declares hidden: true; Git is an indivisible trust boundary",
                )
            )
        vis = fm.get("visibility")
        if isinstance(vis, str) and vis.strip() and vis.strip().lower() != "public":
            findings.append(
                Finding(
                    code="ODKN-W013",
                    subcode="INLINE_HIDDEN_FLAG",
                    severity=SEVERITY_WARNING,
                    concept_id=c.concept_id,
                    path=c.rel_path,
                    message=f"frontmatter declares visibility: {vis.strip()!r}; Git is an indivisible trust boundary",
                )
            )

    for c in concepts:
        src_tlp = concept_tlp_by_id.get(c.concept_id, "")
        src_rank = tlp_rank(src_tlp)
        if src_rank == 0:
            continue
        sup = c.doc.frontmatter.get("superseded_by")
        include_sup = isinstance(sup, str) and bool(sup) and not sup.startswith(("http://", "https://")) and ":" not in sup
        for _decl_p, resolved in extract_xodkn_local_paths(
            c.rel_path, c.doc.frontmatter, include_superseded_by=include_sup
        ):
            target_tlp = concept_tlp_by_path.get(resolved) or concept_tlp_by_path.get(resolved + ".md", "")
            if target_tlp and tlp_rank(target_tlp) > src_rank:
                findings.append(
                    Finding(
                        code="ODKN-E011",
                        subcode="TLP_UPWARD_REFERENCE",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=c.rel_path,
                        message=f"concept ({src_tlp}) references higher-TLP local concept {resolved} ({target_tlp})",
                    )
                )

    return bundle_ceiling, concept_tlp_by_id, findings


def _collect_xodkn_locators(c: ConceptEntry) -> tuple[set[str], set[str]]:
    dist_refs: set[str] = set()
    contract_refs: set[str] = set()
    xodkn = c.doc.frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return dist_refs, contract_refs
    for key, dst in (("distributions", dist_refs), ("contracts", contract_refs)):
        for entry in _as_list(xodkn.get(key)):
            if isinstance(entry.get("ref"), str) and entry["ref"]:
                dst.add(entry["ref"])
            if isinstance(entry.get("path"), str) and entry["path"]:
                p = entry["path"]
                dst.add(p)
                try:
                    dst.add(resolve_bundle_path(c.rel_path, p))
                except ValueError:
                    pass
    return dist_refs, contract_refs


def _validate_cli_sandbox(concept_id: str, access_path: str, idx: int, res: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    wp = res.get("wrapper_provenance")
    if wp not in (str(WRAPPER_PROVENANCE_OFFICIAL), str(WRAPPER_PROVENANCE_THIRD_PARTY)):
        findings.append(
            Finding(
                code="ODKN-E010",
                subcode="ACCESS_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=concept_id,
                path=access_path,
                message=f"resources[{idx}].wrapper_provenance must be official-custodian or third-party-adapter",
            )
        )
    bin_id = str(res.get("binary_id") or "")
    if FORBIDDEN_CLI_SHELL_RE.match(bin_id.lower()):
        findings.append(
            Finding(
                code="ODKN-E010",
                subcode="CLI_FORBIDDEN_FIELD",
                severity=SEVERITY_ERROR,
                concept_id=concept_id,
                path=access_path,
                message=f"resources[{idx}].binary_id {bin_id!r} is a prohibited shell binary",
            )
        )
    if res.get("execution_mode") == "oci-ro":
        digest = str(res.get("container_image_digest") or "")
        if not OCI_DIGEST_RE.match(digest):
            findings.append(
                Finding(
                    code="ODKN-E010",
                    subcode="ACCESS_SCHEMA_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=access_path,
                    message=f"resources[{idx}] execution_mode oci-ro requires valid sha256 container_image_digest",
                )
            )
    seen_dd = False
    for j, item in enumerate(res.get("argv_template") or []):
        if isinstance(item, str):
            if item == "--":
                seen_dd = True
            if FORBIDDEN_CLI_SHELL_RE.match(item.lower()):
                findings.append(
                    Finding(
                        code="ODKN-E010",
                        subcode="CLI_FORBIDDEN_FIELD",
                        severity=SEVERITY_ERROR,
                        concept_id=concept_id,
                        path=access_path,
                        message=f"resources[{idx}].argv_template[{j}] contains prohibited shell {item!r}",
                    )
                )
        elif isinstance(item, dict) and not seen_dd:
            findings.append(
                Finding(
                    code="ODKN-E010",
                    subcode="CLI_FORBIDDEN_FIELD",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=access_path,
                    message=f"resources[{idx}].argv_template[{j}] placeholder must appear after '--' separator",
                )
            )
            break
    return findings


def _validate_concept_access(
    c: ConceptEntry,
    access_path: str,
    raw: bytes,
    has_policy: bool,
    schema: SchemaValidatorFn,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return [
            Finding(
                code="ODKN-E010",
                subcode="ACCESS_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=access_path,
                message=f"invalid JSON in access descriptor: {exc}",
            )
        ]

    err_msg = schema(doc)
    if err_msg:
        findings.append(
            Finding(
                code="ODKN-E010",
                subcode="ACCESS_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=access_path,
                message=f"access descriptor schema validation failed: {err_msg}",
            )
        )

    if not isinstance(doc, dict):
        return findings

    if doc.get("concept_id") != c.concept_id:
        findings.append(
            Finding(
                code="ODKN-E010",
                subcode="ACCESS_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=access_path,
                message=f"concept_id {doc.get('concept_id')!r} does not match expected {c.concept_id!r}",
            )
        )

    dist_refs, contract_refs = _collect_xodkn_locators(c)
    needs_policy = False
    for idx, res in enumerate(doc.get("resources") or []):
        if not isinstance(res, dict):
            continue
        for key in FORBIDDEN_CLI_KEYS:
            if key in res:
                findings.append(
                    Finding(
                        code="ODKN-E010",
                        subcode="CLI_FORBIDDEN_FIELD",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=access_path,
                        message=f"resources[{idx}] contains prohibited key {key!r}",
                    )
                )
        kind = res.get("access_kind")
        if kind == "tabular-descriptor":
            dref = res.get("distribution_ref") or ""
            if not dref or dref not in dist_refs:
                findings.append(
                    Finding(
                        code="ODKN-E003",
                        subcode="ACCESS_REF_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=access_path,
                        message=f"resources[{idx}].distribution_ref {dref!r} not found in x-odkn.distributions[]",
                    )
                )
            cref = res.get("contract_ref") or ""
            if cref and cref not in contract_refs:
                findings.append(
                    Finding(
                        code="ODKN-E003",
                        subcode="ACCESS_REF_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=access_path,
                        message=f"resources[{idx}].contract_ref {cref!r} not found in x-odkn.contracts[]",
                    )
                )
            if res.get("max_bytes_hint") is None:
                findings.append(
                    Finding(
                        code="ODKN-W011",
                        subcode="TABULAR_UNBOUNDED_HINT",
                        severity=SEVERITY_WARNING,
                        concept_id=c.concept_id,
                        path=access_path,
                        message=f"resources[{idx}] tabular-descriptor omits max_bytes_hint",
                    )
                )
        elif kind == "api-stream":
            if res.get("protocol") == "openapi-3.1":
                cref = res.get("contract_ref") or ""
                if not cref or cref not in contract_refs:
                    findings.append(
                        Finding(
                            code="ODKN-E003",
                            subcode="ACCESS_REF_INVALID",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=access_path,
                            message=f"resources[{idx}].contract_ref {cref!r} not found in x-odkn.contracts[]",
                        )
                    )
        elif kind == "data-service":
            dref = res.get("distribution_ref") or ""
            if dref and dref not in dist_refs:
                findings.append(
                    Finding(
                        code="ODKN-E003",
                        subcode="ACCESS_REF_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=access_path,
                        message=f"resources[{idx}].distribution_ref {dref!r} not found in x-odkn.distributions[]",
                    )
                )
            cref = res.get("contract_ref") or ""
            if cref and cref not in contract_refs:
                findings.append(
                    Finding(
                        code="ODKN-E003",
                        subcode="ACCESS_REF_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=access_path,
                        message=f"resources[{idx}].contract_ref {cref!r} not found in x-odkn.contracts[]",
                    )
                )
            if res.get("read_only") is False:
                needs_policy = True
        elif kind == "server-sql":
            needs_policy = True
        elif kind == "cli-sandbox":
            needs_policy = True
            findings.extend(_validate_cli_sandbox(c.concept_id, access_path, idx, res))

    if needs_policy and not has_policy:
        findings.append(
            Finding(
                code="ODKN-W012",
                subcode="PROTECTED_ACCESS_NO_POLICY",
                severity=SEVERITY_WARNING,
                concept_id=c.concept_id,
                path=access_path,
                message="concept declares protected or writable access without .odkn/policy/<concept_id>.policy.json",
            )
        )
    return findings


def _validate_concept_policy(
    bundle: ReadableBundlePort,
    c: ConceptEntry,
    policy_path: str,
    raw: bytes,
    schema: SchemaValidatorFn,
    effective_tlp: str,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return [
            Finding(
                code="ODKN-E009",
                subcode="POLICY_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=policy_path,
                message=f"invalid JSON in governance hint: {exc}",
            )
        ]

    err_msg = schema(doc)
    if err_msg:
        findings.append(
            Finding(
                code="ODKN-E009",
                subcode="POLICY_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=policy_path,
                message=f"governance hint schema validation failed: {err_msg}",
            )
        )

    if not isinstance(doc, dict):
        return findings

    if doc.get("authoritative") is not False:
        findings.append(
            Finding(
                code="ODKN-E009",
                subcode="POLICY_AUTHORITATIVE_TRUE",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=policy_path,
                message='governance hint must explicitly declare "authoritative": false',
            )
        )

    if doc.get("concept_id") != c.concept_id:
        findings.append(
            Finding(
                code="ODKN-E009",
                subcode="POLICY_SCHEMA_INVALID",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=policy_path,
                message=f"concept_id {doc.get('concept_id')!r} does not match expected {c.concept_id!r}",
            )
        )

    odrl = doc.get("odrl_policy_ref")
    if isinstance(odrl, dict):
        odrl_path = str(odrl.get("path") or "")
        clean_ref = posixpath.normpath(odrl_path.lstrip("/"))
        if not clean_ref.startswith(".odkn/policy/") or ".." in odrl_path:
            findings.append(
                Finding(
                    code="ODKN-E003",
                    subcode="POLICY_REF_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=policy_path,
                    message=f"odrl_policy_ref.path {odrl_path!r} must stay confined under .odkn/policy/",
                )
            )
        elif not bundle.exists(clean_ref):
            findings.append(
                Finding(
                    code="ODKN-E003",
                    subcode="POLICY_REF_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=c.concept_id,
                    path=policy_path,
                    message=f"odrl_policy_ref.path {clean_ref!r} not found in bundle",
                )
            )
        else:
            actual = bundle.sha256_file(clean_ref)
            declared = str(odrl.get("sha256") or "")
            if actual.lower() != declared.lower():
                findings.append(
                    Finding(
                        code="ODKN-E005",
                        subcode="POLICY_HASH_MISMATCH",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=policy_path,
                        message=f"odrl_policy_ref.sha256 mismatch for {clean_ref}",
                    )
                )

    tier = str(doc.get("access_tier_hint") or "")
    guardrails = doc.get("client_guardrails") or {}
    allow_llm = bool(guardrails.get("allow_external_llm_context", False)) if isinstance(guardrails, dict) else False
    rank = tlp_rank(effective_tlp)
    is_restricted_tier = tier in ("L2", "L3")
    is_open_tier = tier in ("L0", "L1")

    if allow_llm and (is_restricted_tier or rank >= tlp_rank(TLP_GREEN)):
        findings.append(
            Finding(
                code="ODKN-E012",
                subcode="POLICY_LLM_CONTEXT_VIOLATION",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=policy_path,
                message=f"allow_external_llm_context must be false for tier {tier!r} / effective TLP {str(effective_tlp)!r}",
            )
        )
    if (rank >= tlp_rank(TLP_AMBER) and is_open_tier) or (effective_tlp == str(TLP_CLEAR) and is_restricted_tier):
        findings.append(
            Finding(
                code="ODKN-E012",
                subcode="POLICY_TIER_TLP_MISMATCH",
                severity=SEVERITY_ERROR,
                concept_id=c.concept_id,
                path=policy_path,
                message=f"access_tier_hint {tier!r} contradicts effective TLP {str(effective_tlp)!r}",
            )
        )

    return findings


def _validate_access_and_governance(
    bundle: ReadableBundlePort,
    concepts: list[ConceptEntry],
    concept_tlp_by_id: Mapping[str, str],
    access_schema: SchemaValidatorFn,
    policy_schema: SchemaValidatorFn,
    manifest_schema: SchemaValidatorFn,
) -> list[Finding]:
    findings: list[Finding] = []
    known = {c.concept_id: c for c in concepts}

    for c in concepts:
        policy_path = f".odkn/policy/{c.concept_id}.policy.json"
        has_policy = bundle.exists(policy_path)
        access_path = f".odkn/access/{c.concept_id}.access.json"
        if bundle.exists(access_path):
            acc_raw = _read_control_bytes_for_validation(bundle, access_path, findings, concept_id=c.concept_id)
            if acc_raw is not None:
                findings.extend(_validate_concept_access(c, access_path, acc_raw, has_policy, access_schema))
        if has_policy:
            pol_raw = _read_control_bytes_for_validation(bundle, policy_path, findings, concept_id=c.concept_id)
            if pol_raw is not None:
                findings.extend(
                    _validate_concept_policy(
                        bundle, c, policy_path, pol_raw, policy_schema, concept_tlp_by_id.get(c.concept_id, "")
                    )
                )

    for dir_name, suffix in ((".odkn/access", ".access.json"), (".odkn/policy", ".policy.json")):
        for rel in bundle.list_files(dir_name):
            if not rel.endswith(suffix):
                continue
            cid = rel[len(dir_name) + 1 : -len(suffix)]
            if cid not in known:
                findings.append(
                    Finding(
                        code="ODKN-E003",
                        subcode="ORPHAN_DESCRIPTOR",
                        severity=SEVERITY_ERROR,
                        concept_id=cid,
                        path=rel,
                        message=f"orphan descriptor {rel} has no matching {cid}.md concept",
                    )
                )

    if bundle.exists(".odkn/manifest.json"):
        man_raw = _read_control_bytes_for_validation(bundle, ".odkn/manifest.json", findings)
        if man_raw is not None:
            try:
                doc = json.loads(man_raw.decode("utf-8"))
            except Exception as exc:
                findings.append(
                    Finding(
                        code="ODKN-E002",
                        severity=SEVERITY_ERROR,
                        path=".odkn/manifest.json",
                        message=f"invalid JSON in .odkn/manifest.json: {exc}",
                    )
                )
            else:
                err_msg = manifest_schema(doc)
                if err_msg:
                    findings.append(
                        Finding(
                            code="ODKN-E002",
                            severity=SEVERITY_ERROR,
                            path=".odkn/manifest.json",
                            message=f"manifest schema validation failed: {err_msg}",
                        )
                    )

    return findings


def validate_bundle_workflow(
    bundle: ReadableBundlePort,
    opts: ValidationOptions | None = None,
    *,
    parse_document_fn: FrontmatterParserFn,
    fm_schema: SchemaValidatorFn,
    access_schema: SchemaValidatorFn,
    policy_schema: SchemaValidatorFn,
    manifest_schema: SchemaValidatorFn,
    contract_registry: ContractAdapterRegistry | None = None,
    parse_contract_fn: ContractParserFn | None = None,
) -> list[Finding]:
    """Validate an ODKN bundle structurally across Layer 1, Layer 2, Layer 3, and optional Crosswalks."""
    opts = opts or ValidationOptions()
    findings: list[Finding] = []
    idx_fm: dict[str, Any] | None = None
    prefixes: dict[str, str] = {}
    type_map: dict[str, str] = {}
    bundle_license = ""

    if bundle.exists("index.md"):
        idx_raw = _read_control_bytes_for_validation(bundle, "index.md", findings)
        if idx_raw is not None:
            try:
                idx_doc = parse_document_fn(idx_raw)
            except Exception as exc:
                findings.append(Finding(code="ODKN-E001", severity=SEVERITY_ERROR, path="index.md", message=str(exc)))
            else:
                idx_fm = idx_doc.frontmatter
                for amb_msg in idx_doc.ambiguous_yaml11_keys:
                    findings.append(
                        Finding(
                            code="ODKN-W007",
                            subcode="YAML_11_AMBIGUOUS_SCALAR",
                            severity=SEVERITY_WARNING,
                            path="index.md",
                            message=amb_msg,
                        )
                    )
                if isinstance(idx_fm.get("license"), str):
                    bundle_license = idx_fm["license"]
                if idx_fm.get("x-odkn") is not None:
                    err_msg = fm_schema(_normalize_frontmatter(idx_fm))
                    if err_msg:
                        findings.append(
                            Finding(
                                code="ODKN-E002",
                                severity=SEVERITY_ERROR,
                                path="index.md",
                                message=f"schema validation failed: {err_msg}",
                            )
                        )
                xodkn = idx_fm.get("x-odkn")
                if isinstance(xodkn, dict):
                    if isinstance(xodkn.get("prefixes"), dict):
                        for k, v in xodkn["prefixes"].items():
                            if isinstance(v, str):
                                prefixes[k] = v
                    if isinstance(xodkn.get("type_map"), dict):
                        for k, v in xodkn["type_map"].items():
                            if isinstance(v, str):
                                type_map[k.lower()] = v

    concepts: list[ConceptEntry] = []
    for rel in bundle.list_files():
        if not rel.endswith(".md"):
            continue
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts):
            continue
        if is_reserved_nav_path(rel):
            continue
        raw_md = _read_control_bytes_for_validation(bundle, rel, findings, concept_id=rel[:-3])
        if raw_md is None:
            continue
        try:
            c_doc = parse_document_fn(raw_md)
        except Exception as exc:
            findings.append(
                Finding(code="ODKN-E001", severity=SEVERITY_ERROR, concept_id=rel[:-3], path=rel, message=str(exc))
            )
            continue
        if not is_concept_frontmatter(c_doc.frontmatter):
            continue
        concepts.append(ConceptEntry(concept_id=rel[:-3], rel_path=rel, raw=raw_md, doc=c_doc))
    concepts.sort(key=lambda e: e.concept_id)

    _, concept_tlp_by_id, tlp_findings = _validate_tlp_and_visibility(idx_fm, concepts)
    findings.extend(tlp_findings)

    for c in concepts:
        findings.extend(_validate_concept(bundle, c, fm_schema, prefixes, type_map, bundle_license))

    findings.extend(
        _validate_access_and_governance(
            bundle, concepts, concept_tlp_by_id, access_schema, policy_schema, manifest_schema
        )
    )

    for nav_rel in walk_navigation_files_workflow(bundle):
        nav_raw = _read_control_bytes_for_validation(bundle, nav_rel, findings)
        if nav_raw is None:
            continue
        nav_text = nav_raw.decode("utf-8", errors="replace")
        ipi_msg = scan_ipi(nav_text)
        if ipi_msg:
            findings.append(
                Finding(
                    code="ODKN-W006",
                    subcode="IPI_DETECTED",
                    severity=SEVERITY_WARNING,
                    path=nav_rel,
                    message=ipi_msg,
                )
            )

    if opts.check_crosswalk:
        if contract_registry is None or parse_contract_fn is None:
            raise ValueError("check_crosswalk=True requires contract_registry and parse_contract_fn")
        findings.extend(
            validate_crosswalks_workflow(
                bundle,
                parse_document_fn=parse_document_fn,
                parse_contract_fn=parse_contract_fn,
                registry=contract_registry,
            )
        )

    return sort_findings(findings)


def validate_and_verify_bundle_workflow(
    bundle: ReadableBundlePort,
    val_opts: ValidationOptions | None = None,
    *,
    verify: bool = False,
    verify_opts: VerifyOptions | None = None,
    parse_document_fn: FrontmatterParserFn,
    fm_schema: SchemaValidatorFn,
    access_schema: SchemaValidatorFn,
    policy_schema: SchemaValidatorFn,
    manifest_schema: SchemaValidatorFn,
    provider_lookup_factory: Callable[[VerifyOptions], ProviderLookupPort],
    state_store_factory: Callable[[VerifyOptions], SnapshotStateStorePort],
    contract_registry: ContractAdapterRegistry | None = None,
    parse_contract_fn: ContractParserFn | None = None,
) -> list[Finding]:
    """Run structural validation and optional offline verification in a single control-plane pass."""
    v_opts = val_opts or ValidationOptions()
    vres: BundleVerifyResult | None = None
    target_bundle: ReadableBundlePort = bundle

    if verify or (verify_opts is not None and verify_opts.require_signed):
        eff_vopts = verify_opts or VerifyOptions(min_trust=v_opts.min_trust)
        vres = verify_bundle_workflow(
            bundle,
            eff_vopts,
            parse_document_fn=parse_document_fn,
            provider_lookup=provider_lookup_factory(eff_vopts),
            state_store=state_store_factory(eff_vopts),
        )
        target_bundle = OverlayBundle(
            vres.file_bytes,
            bundle,
            rejected_paths=vres.oversize_paths,
        )

    structural_findings = validate_bundle_workflow(
        target_bundle,
        v_opts,
        parse_document_fn=parse_document_fn,
        fm_schema=fm_schema,
        access_schema=access_schema,
        policy_schema=policy_schema,
        manifest_schema=manifest_schema,
        contract_registry=contract_registry,
        parse_contract_fn=parse_contract_fn,
    )

    if vres is None:
        return structural_findings

    seen_keys = {
        (f.path, f.code, f.subcode, str(f.severity), f.concept_id) for f in structural_findings
    }
    merged = list(structural_findings)
    verify_findings: list[Finding] = list(vres.bundle_findings)
    for rep in vres.reports.values():
        verify_findings.extend(rep.diagnostics)
    for rep in vres.access_reports.values():
        verify_findings.extend(rep.diagnostics)
    for rep in vres.policy_reports.values():
        verify_findings.extend(rep.diagnostics)

    for vf in verify_findings:
        key = (vf.path, vf.code, vf.subcode, str(vf.severity), vf.concept_id)
        if key not in seen_keys:
            merged.append(vf)
    return sort_findings(merged)
