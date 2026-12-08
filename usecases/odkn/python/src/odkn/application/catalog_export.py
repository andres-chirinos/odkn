"""Pure port-injected offline static catalog compiler workflow (`export_catalog_workflow`)."""

from __future__ import annotations

import csv
import io
import posixpath
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..domain.catalog_rules import (
    TABLE_SCHEMAS,
    build_edge_id,
    build_variable_row_key,
    canonical_json_dumps,
    derive_access_rights,
    derive_bundle_slug,
    derive_dataspace_facets,
    extract_fenced_code_blocks,
    extract_summary,
    extract_vendor_extensions,
    infer_preview_logical_type,
    normalize_yaml_value,
    pack_items_by_size,
    render_catalog_jsonld,
    render_llms_full_txt,
    render_llms_txt,
    render_well_known_odkn,
    sanitize_doc_layers,
    scrub_or_check_markdown_links,
    serialize_csv_rows,
    serialize_ndjson_rows,
    validate_bundle_slug,
)
from ..domain.crosswalk_rules import is_csv_distribution
from ..domain.memory_bundle import OverlayBundle
from ..domain.models import (
    CATALOG_FORMAT_VERSION,
    ODKN_VERSION,
    SCHEMA_VERSION,
    SEVERITY_ERROR,
    CatalogExportError,
    CatalogExportOptions,
    CatalogExportReport,
    ContractField,
    Finding,
    MinTrustProfile,
    NodeTrustConfig,
    OKFDocument,
    ValidationOptions,
    VerifiedConceptView,
    sort_findings,
)
from ..domain.okf_rules import (
    DEFAULT_TYPE_CATEGORY,
    VERIFIED_ASSET_DEFAULT_MAX_BYTES,
    extract_xodkn_local_paths,
    format_rfc3339_utc,
    resolve_bundle_path,
    sha256_hex,
)
from ..domain.ports import (
    AtomicBundleWriterPort,
    ContractAdapterRegistry,
    ContractParserFn,
    FrontmatterParserFn,
    ProviderLookupPort,
    ReadableBundlePort,
    SchemaValidatorFn,
    SnapshotStateStorePort,
    VerifyOptions,
)
from ..domain.security import scan_ipi, scan_pii
from ..domain.tlp import TLP_AMBER, TLP_CLEAR, TLP_GREEN, TLP_RED, extract_tlp_tags, tlp_rank
from ..domain.value_objects import SecurityClassification
from .bundle_verifier import BundleVerifierCore
from .schema_index_service import (
    extract_concept_contract_fields_workflow,
    resolve_variable_binding_workflow,
    split_variable_resource_ref,
    synthesize_concept_schema_markdown_workflow,
)
from .validate_bundle import validate_bundle_workflow
from .verify_bundle import extract_bundle_id_workflow, verify_bundle_workflow

_IPI_SUBCODES = frozenset(
    {"IPI_DETECTED", "DRIFT_IPI_REJECTED", "CROSSWALK_IPI_DETECTED", "DEPRECATED_RAW_IPI"}
)
_PREVIEW_MAX_BYTES = 256 * 1024
_NON_BIJECTIVE_CARDINALITIES = frozenset({"1:N", "N:1", "M:N", "1:0", "0:1"})


@dataclass
class _PreparedBundle:
    slug: str
    bundle_id: str
    overlay: OverlayBundle
    verifier: BundleVerifierCore
    root_doc: OKFDocument
    base_uri: str | None
    did: str | None
    admitted: list[tuple[VerifiedConceptView, str]]  # (view, export_tlp)
    admitted_by_rel: dict[str, tuple[VerifiedConceptView, str]]
    admitted_by_cid: dict[str, tuple[VerifiedConceptView, str]]
    tlp_omitted_rels: set[str]
    trust_omitted_rels: set[str]
    tlp_omitted_cids: set[str]
    trust_omitted_cids: set[str]
    admitted_assets: dict[str, str]
    tlp_omitted_assets: set[str]
    omitted_tlp_count: int
    omitted_trust_count: int


def _validate_options(bundles: Sequence[tuple[str, ReadableBundlePort]], opts: CatalogExportOptions) -> None:
    if not bundles:
        raise ValueError("at least one bundle must be provided")
    valid_profiles = {str(m) for m in MinTrustProfile}
    if opts.min_trust not in valid_profiles:
        raise ValueError(f"invalid min_trust {opts.min_trust!r}; expected one of {sorted(valid_profiles)}")
    if opts.max_tlp not in (str(TLP_CLEAR), str(TLP_GREEN)):
        raise ValueError(f"invalid max_tlp {opts.max_tlp!r}; static exports only support TLP:CLEAR or TLP:GREEN")
    if opts.max_tlp == str(TLP_GREEN) and not opts.acknowledge_static_exposure:
        raise ValueError("exporting --max-tlp TLP:GREEN requires --acknowledge-static-exposure")
    if not isinstance(opts.max_preview_rows, int) or isinstance(opts.max_preview_rows, bool):
        raise ValueError("max_preview_rows must be an integer in 0..200")
    if opts.max_preview_rows < 0 or opts.max_preview_rows > 200:
        raise ValueError(f"max_preview_rows {opts.max_preview_rows} outside allowed range 0..200")
    if opts.bundle_slugs:
        if len(opts.bundle_slugs) != len(bundles):
            raise ValueError(
                f"bundle_slugs length ({len(opts.bundle_slugs)}) must match bundles count ({len(bundles)})"
            )
        for slug in opts.bundle_slugs:
            validate_bundle_slug(slug)


def _iter_string_leaves(val: Any) -> list[str]:
    out: list[str] = []
    if isinstance(val, str):
        if val:
            out.append(val)
    elif isinstance(val, Mapping):
        for v in val.values():
            out.extend(_iter_string_leaves(v))
    elif isinstance(val, (list, tuple)):
        for item in val:
            out.extend(_iter_string_leaves(item))
    return out


def _check_strings_for_ipi(strings: Sequence[str], *, path: str, concept_id: str, label: str) -> list[Finding]:
    findings: list[Finding] = []
    for text in strings:
        hit = scan_ipi(text)
        if hit:
            findings.append(
                Finding(
                    code="ODKN-E014",
                    subcode="IPI_DETECTED",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=path,
                    message=f"indirect prompt injection detected in {label}: {hit}",
                )
            )
            break
    return findings


def _compute_export_tlp(
    item: VerifiedConceptView,
    root_tlp_ceiling: str,
    access_tier_hint: str | None,
) -> str:
    valid_tlps, _ = extract_tlp_tags(item.entry.doc.frontmatter)
    if valid_tlps:
        return max(valid_tlps, key=tlp_rank)
    if access_tier_hint in ("L2", "L3"):
        cands = [c for c in (root_tlp_ceiling, str(TLP_AMBER)) if c]
        return max(cands, key=tlp_rank)
    if root_tlp_ceiling:
        return root_tlp_ceiling
    return str(TLP_CLEAR)


def _raise_upward_ref(path: str, message: str, *, concept_id: str = "") -> None:
    finding = Finding(
        code="ODKN-E011",
        subcode="TLP_UPWARD_REFERENCE",
        severity=SEVERITY_ERROR,
        concept_id=concept_id,
        path=path,
        message=message,
    )
    raise CatalogExportError(finding.message, (finding,))


def _collect_nested_frictionless_assets(
    overlay: OverlayBundle,
    admitted_assets: dict[str, str],
    parse_contract_fn: ContractParserFn,
) -> None:
    """Add SHA-256 hashes of nested external Frictionless Table Schema files referenced in admitted datapackages."""
    for rel_path in list(admitted_assets.keys()):
        if not rel_path.lower().endswith(("datapackage.json", "datapackage.yaml", "datapackage.yml")):
            continue
        if not overlay.exists(rel_path):
            continue
        raw, _ = overlay.read_verified_blob(rel_path, max_bytes=VERIFIED_ASSET_DEFAULT_MAX_BYTES)
        parsed = parse_contract_fn(raw, rel_path)
        resources = parsed.get("resources") if isinstance(parsed, Mapping) else None
        if not isinstance(resources, list):
            continue
        for res in resources:
            schema_ref = res.get("schema") if isinstance(res, Mapping) else None
            if isinstance(schema_ref, str) and schema_ref and not schema_ref.startswith(("http://", "https://")):
                nested_rel = resolve_bundle_path(rel_path, schema_ref)
                if nested_rel not in admitted_assets and overlay.exists(nested_rel):
                    _, digest = overlay.read_verified_blob(nested_rel, max_bytes=VERIFIED_ASSET_DEFAULT_MAX_BYTES)
                    admitted_assets[nested_rel] = digest


def _make_asset_reader(
    overlay: OverlayBundle,
    admitted_assets: Mapping[str, str],
    tlp_omitted_assets: set[str],
    source_rel_path: str,
) -> Callable[[str], bytes]:
    def _reader(rel_path: str) -> bytes:
        clean = posixpath.normpath(rel_path.lstrip("/"))
        if clean in tlp_omitted_assets:
            _raise_upward_ref(source_rel_path, f"concept {source_rel_path!r} references restricted asset {clean!r}")
        expected = admitted_assets.get(clean)
        if expected is None:
            raise KeyError(clean)
        raw, actual = overlay.read_verified_blob(clean, max_bytes=VERIFIED_ASSET_DEFAULT_MAX_BYTES)
        if actual.lower() != expected.lower():
            raise CatalogExportError(f"verified asset hash mismatch for {clean!r}")
        return raw

    return _reader


def _resolve_odkn_category(
    frontmatter: Mapping[str, Any],
    root_type_map: Mapping[str, str] | None = None,
) -> str:
    valid_cats = ("generic", "data", "service", "metric", "computation")
    xodkn = frontmatter.get("x-odkn")
    if isinstance(xodkn, Mapping):
        for key in ("class", "category"):
            cat = xodkn.get(key)
            if isinstance(cat, str) and cat in valid_cats:
                return cat
    raw_type = str(frontmatter.get("type") or "").strip().lower()
    if root_type_map:
        mapped = root_type_map.get(raw_type)
        if isinstance(mapped, str) and mapped in valid_cats:
            return mapped
    return DEFAULT_TYPE_CATEGORY.get(raw_type, "generic")


def _extract_non_tlp_tags_pipe(frontmatter: Mapping[str, Any]) -> str:
    raw = frontmatter.get("tags")
    tags: list[str] = []
    if isinstance(raw, str) and raw.strip():
        tags = [raw.strip()]
    elif isinstance(raw, list):
        tags = [str(t).strip() for t in raw if isinstance(t, str) and t.strip()]
    clean = sorted({t for t in tags if not t.lower().startswith("tlp:")})
    return "|".join(clean)


def _extract_coverage(
    frontmatter: Mapping[str, Any],
    observed_profile: Mapping[str, Any] | None,
    *,
    allow_drift_fallback: bool,
) -> tuple[str | None, str | None, str | None, float | None, float | None, float | None, float | None]:
    xodkn = frontmatter.get("x-odkn") if isinstance(frontmatter.get("x-odkn"), Mapping) else {}
    cov = xodkn.get("coverage") if isinstance(xodkn.get("coverage"), Mapping) else {}

    t_start: str | None = None
    t_end: str | None = None
    temp = cov.get("temporal") if isinstance(cov.get("temporal"), Mapping) else {}
    if temp.get("start") is not None:
        t_start = str(normalize_yaml_value(temp["start"]))
    if temp.get("end") is not None:
        t_end = str(normalize_yaml_value(temp["end"]))

    raw_periodicity = temp.get("accrual_periodicity") or cov.get("accrual_periodicity")
    periodicity = str(raw_periodicity) if raw_periodicity else None

    bbox_vals: list[float | None] = [None, None, None, None]
    raw_bbox = cov.get("spatial_bbox")
    if isinstance(raw_bbox, list) and len(raw_bbox) == 4 and all(isinstance(v, (int, float)) for v in raw_bbox):
        bbox_vals = [float(v) for v in raw_bbox]

    if allow_drift_fallback and isinstance(observed_profile, Mapping):
        obs_t = observed_profile.get("observed_temporal")
        if isinstance(obs_t, Mapping):
            if t_start is None and obs_t.get("start"):
                t_start = str(obs_t["start"])
            if t_end is None and obs_t.get("end"):
                t_end = str(obs_t["end"])
        obs_b = observed_profile.get("observed_bbox")
        if (
            bbox_vals[0] is None
            and isinstance(obs_b, list)
            and len(obs_b) == 4
            and all(isinstance(v, (int, float)) for v in obs_b)
        ):
            bbox_vals = [float(v) for v in obs_b]

    return t_start, t_end, periodicity, bbox_vals[0], bbox_vals[1], bbox_vals[2], bbox_vals[3]


def _extract_local_csv_preview(
    overlay: OverlayBundle,
    node_key: str,
    rel_path: str,
    expected_sha: str,
    max_preview_rows: int,
    contract_types_by_name: Mapping[str, str],
    pii_warnings: list[str],
) -> dict[str, Any] | None:
    """Stream up to 256 KiB / max_preview_rows from a verified local CSV with single-pass SHA-256 verification."""
    with overlay.open_bounded_stream(rel_path, max_bytes=_PREVIEW_MAX_BYTES, compute_full_sha256=True) as bs:
        if bs.full_sha256 is None or bs.full_sha256.lower() != expected_sha.lower():
            raise CatalogExportError(
                f"preview SHA-256 mismatch for {rel_path!r} ({bs.full_sha256} != {expected_sha})"
            )
        prefix = bs.stream.read()
        stream_truncated = bs.truncated

    text = prefix.decode("utf-8", errors="replace")
    if stream_truncated and "\n" in text:
        text = text.rsplit("\n", 1)[0] + "\n"

    reader = csv.reader(io.StringIO(text))
    try:
        headers = next(reader)
    except StopIteration:
        return None

    headers = [str(h) for h in headers]
    if not headers:
        return None

    rows: list[list[str]] = []
    truncated = stream_truncated
    for row in reader:
        if len(rows) >= max_preview_rows:
            truncated = True
            break
        padded = [str(row[i]) if i < len(row) else "" for i in range(len(headers))]
        rows.append(padded)

    # Fail-closed IPI check across headers and every sampled cell.
    all_cells = list(headers) + [cell for r in rows for cell in r]
    ipi_findings = _check_strings_for_ipi(all_cells, path=rel_path, concept_id=node_key, label="CSV preview")
    if ipi_findings:
        raise CatalogExportError(ipi_findings[0].message, tuple(ipi_findings))

    # Non-blocking operator PII warning over newline-delimited header+rows buffer (triggers SENSITIVE_COLS).
    csv_buf = io.StringIO()
    cw = csv.writer(csv_buf, lineterminator="\n")
    cw.writerow(headers)
    for r in rows:
        cw.writerow(r)
    pii_hit = scan_pii(csv_buf.getvalue())
    if pii_hit:
        pii_warnings.append(f"{node_key} ({rel_path}): {pii_hit}")

    columns: list[dict[str, str]] = []
    for col_idx, col_name in enumerate(headers):
        col_vals = [r[col_idx] for r in rows]
        ltype = infer_preview_logical_type(col_vals, contract_types_by_name.get(col_name, ""))
        columns.append({"name": col_name, "logical_type": ltype})

    return {
        "node_key": node_key,
        "distribution_path": rel_path,
        "sha256": expected_sha.lower(),
        "columns": columns,
        "rows": rows,
        "rows_sampled": len(rows),
        "truncated": truncated,
    }


def _inspect_crosswalk_summary(
    overlay: OverlayBundle,
    item: VerifiedConceptView,
    admitted_assets: Mapping[str, str],
    tlp_omitted_rels: set[str],
    trust_omitted_rels: set[str],
) -> tuple[list[str], str | None, str | None, list[str]]:
    """Inspect admitted Crosswalk CSV for non-bijective cardinalities, validity range, and rule_ref scrubbing."""
    xodkn = item.entry.doc.frontmatter.get("x-odkn")
    if not isinstance(xodkn, Mapping):
        return [], None, None, []
    raw_dists = xodkn.get("distributions")
    dists = [raw_dists] if isinstance(raw_dists, Mapping) else (raw_dists if isinstance(raw_dists, list) else [])

    non_bij: set[str] = set()
    valid_froms: list[str] = []
    valid_tos: list[str] = []
    admitted_rule_rels: list[str] = []

    for d in dists:
        if not isinstance(d, Mapping) or not is_csv_distribution(dict(d)):
            continue
        try:
            rel = resolve_bundle_path(item.entry.rel_path, str(d["path"]).strip())
        except ValueError:
            continue
        expected = admitted_assets.get(rel)
        if expected is None or not overlay.exists(rel):
            continue
        with overlay.open_bounded_stream(rel, max_bytes=_PREVIEW_MAX_BYTES, compute_full_sha256=True) as bs:
            if bs.full_sha256 is None or bs.full_sha256.lower() != expected.lower():
                raise CatalogExportError(f"crosswalk CSV hash mismatch for {rel!r}")
            raw_text = bs.stream.read().decode("utf-8", errors="replace")
        reader = csv.DictReader(io.StringIO(raw_text))
        for row in reader:
            card = str(row.get("cardinality") or "").strip()
            if card in _NON_BIJECTIVE_CARDINALITIES:
                non_bij.add(card)
            vf = str(row.get("valid_from") or "").strip()
            vt = str(row.get("valid_to") or "").strip()
            if vf:
                valid_froms.append(vf)
            if vt:
                valid_tos.append(vt)
            rref = str(row.get("rule_ref") or "").strip()
            if rref and not rref.startswith(("http://", "https://")):
                try:
                    resolved_r = resolve_bundle_path(item.entry.rel_path, rref)
                except ValueError:
                    continue
                if resolved_r in tlp_omitted_rels:
                    _raise_upward_ref(
                        rel,
                        f"crosswalk rule_ref {rref!r} targets restricted rule {resolved_r!r}",
                        concept_id=item.entry.concept_id,
                    )
                if resolved_r not in trust_omitted_rels:
                    admitted_rule_rels.append(resolved_r)
        break

    return (
        sorted(non_bij),
        min(valid_froms) if valid_froms else None,
        max(valid_tos) if valid_tos else None,
        sorted(set(admitted_rule_rels)),
    )


def _scrub_observed_profile_rule_refs(
    observed_profile: Mapping[str, Any] | None,
    concept_rel: str,
    concept_id: str,
    tlp_omitted_rels: set[str],
    trust_omitted_rels: set[str],
) -> tuple[dict[str, Any] | None, list[str]]:
    """Fail closed on > max_tlp check rule_refs; null out trust-omitted rule_refs; return admitted rule_rels."""
    if not isinstance(observed_profile, Mapping):
        return None, []
    prof = normalize_yaml_value(observed_profile)
    admitted_rules: list[str] = []
    checks = prof.get("checks")
    if isinstance(checks, list):
        for chk in checks:
            if not isinstance(chk, dict):
                continue
            rref = chk.get("rule_ref")
            if isinstance(rref, str) and rref.strip() and not rref.strip().startswith(("http://", "https://")):
                try:
                    resolved = resolve_bundle_path(concept_rel, rref.strip())
                except ValueError:
                    continue
                if resolved in tlp_omitted_rels:
                    _raise_upward_ref(
                        concept_rel,
                        f"drift check rule_ref {rref!r} targets restricted rule {resolved!r}",
                        concept_id=concept_id,
                    )
                if resolved in trust_omitted_rels:
                    chk["rule_ref"] = None
                else:
                    admitted_rules.append(resolved)
    return prof, sorted(set(admitted_rules))


def _resolve_external_or_sibling_target(
    ref_str: str,
    current_bundle: _PreparedBundle,
    all_bundles: Sequence[_PreparedBundle],
    source_rel_path: str,
) -> tuple[str, str | None, str | None] | None:
    """Resolve an IRI/CURIE/local ref to `(target_kind, target_node_key, target_iri)` or `None` if trust-omitted."""
    clean = ref_str.strip()
    if not clean:
        return None

    # Local bundle path check
    if not clean.startswith(("http://", "https://")) and ":" not in clean:
        path_only = clean.split("#", 1)[0]
        try:
            resolved = resolve_bundle_path(source_rel_path, path_only)
        except ValueError:
            return ("external_iri", None, clean)
        if resolved in current_bundle.tlp_omitted_rels:
            _raise_upward_ref(
                source_rel_path,
                f"reference {clean!r} from {source_rel_path!r} targets restricted path {resolved!r}",
            )
        if resolved in current_bundle.trust_omitted_rels:
            return None
        if resolved in current_bundle.admitted_by_rel:
            v, _ = current_bundle.admitted_by_rel[resolved]
            return ("internal", f"{current_bundle.slug}:{v.entry.concept_id}", None)
        return ("external_iri", None, clean)

    # Check sibling/same bundle base_uri match
    for other in all_bundles:
        if not other.base_uri:
            continue
        prefix = other.base_uri.rstrip("/") + "/"
        if clean.startswith(prefix):
            rel_part = clean[len(prefix) :].split("#", 1)[0].strip("/")
            rel_md = rel_part if rel_part.endswith(".md") else f"{rel_part}.md"
            cid = rel_md[:-3]
            if rel_md in other.tlp_omitted_rels or cid in other.tlp_omitted_cids:
                _raise_upward_ref(
                    source_rel_path,
                    f"IRI reference {clean!r} targets restricted concept {cid!r} in bundle {other.slug!r}",
                )
            if rel_md in other.trust_omitted_rels or cid in other.trust_omitted_cids:
                return None
            if cid in other.admitted_by_cid:
                kind = "internal" if other.slug == current_bundle.slug else "sibling_bundle"
                return (kind, f"{other.slug}:{cid}", None)

    return ("external_iri", None, clean)


def _check_okf_path_fields(
    frontmatter: Mapping[str, Any],
    base_rel: str,
    pb: _PreparedBundle,
) -> None:
    """Enforce Surface 5 fail-closed check on OKF §6.2 path fields (resource, computation, executor/attester)."""
    candidates: list[str] = []
    for k in ("resource", "computation"):
        v = frontmatter.get(k)
        if isinstance(v, str) and v.strip():
            candidates.append(v.strip())
    for nested_k in ("executor", "attester"):
        nested = frontmatter.get(nested_k)
        if isinstance(nested, Mapping):
            rv = nested.get("resource")
            if isinstance(rv, str) and rv.strip():
                candidates.append(rv.strip())

    for raw_p in candidates:
        if raw_p.startswith(("http://", "https://")):
            continue
        path_only = raw_p.split("#", 1)[0]
        try:
            resolved = resolve_bundle_path(base_rel, path_only)
        except ValueError:
            continue
        if resolved in pb.tlp_omitted_rels or resolved in pb.tlp_omitted_assets:
            _raise_upward_ref(
                base_rel,
                f"OKF path field {raw_p!r} in {base_rel!r} targets restricted path {resolved!r}",
            )


def _make_variable_relation_filter(
    pb: _PreparedBundle,
    owner_tlp: str,
) -> Callable[[str, str], bool]:
    def _rel_filter(var_rel_path: str, rel_str: str) -> bool:
        parts = rel_str.split("->", 1)
        if len(parts) != 2:
            return True
        target = parts[1].strip()
        if not target or target.startswith(("http://", "https://")) or ":" in target:
            return True
        try:
            resolved = resolve_bundle_path(var_rel_path, target.split("#", 1)[0])
        except ValueError:
            return True
        if resolved in pb.tlp_omitted_rels:
            _raise_upward_ref(
                var_rel_path,
                f"Variable relation {rel_str!r} targets restricted concept {resolved!r}",
            )
        if resolved in pb.trust_omitted_rels:
            return False
        if resolved in pb.admitted_by_rel:
            _, t_tlp = pb.admitted_by_rel[resolved]
            if tlp_rank(t_tlp) > tlp_rank(owner_tlp):
                return False
        return True

    return _rel_filter


def _filter_frontmatter_entries(
    entries: Any,
    base_rel: str,
    pb: _PreparedBundle,
) -> list[dict[str, Any]]:
    items = [entries] if isinstance(entries, Mapping) else (entries if isinstance(entries, list) else [])
    kept: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        p = item.get("path")
        if isinstance(p, str) and p.strip() and not p.strip().startswith(("http://", "https://")):
            path_only = p.strip().split("#", 1)[0]
            try:
                resolved = resolve_bundle_path(base_rel, path_only)
            except ValueError:
                kept.append(normalize_yaml_value(item))
                continue
            if resolved in pb.tlp_omitted_rels or resolved in pb.tlp_omitted_assets:
                _raise_upward_ref(
                    base_rel,
                    f"frontmatter path {p!r} in {base_rel!r} targets restricted path {resolved!r}",
                )
            if resolved in pb.trust_omitted_rels:
                continue
        kept.append(normalize_yaml_value(item))
    return kept


def _extract_bundle_phase1_and_phase2(
    source_hint: str,
    bundle: ReadableBundlePort,
    explicit_slug: str | None,
    opts: CatalogExportOptions,
    resolved_now: datetime,
    *,
    node_config: NodeTrustConfig,
    parse_document_fn: FrontmatterParserFn,
    parse_contract_fn: ContractParserFn,
    fm_schema: SchemaValidatorFn,
    access_schema: SchemaValidatorFn,
    policy_schema: SchemaValidatorFn,
    manifest_schema: SchemaValidatorFn,
    concept_drift_schema: SchemaValidatorFn,
    heartbeat_schema: SchemaValidatorFn,
    observed_profile_schema: SchemaValidatorFn,
    contract_registry: ContractAdapterRegistry,
    provider_lookup: ProviderLookupPort,
    state_store: SnapshotStateStorePort,
) -> _PreparedBundle:
    # Phase 1: Single-pass verification -> OverlayBundle -> validate_bundle_workflow + BundleVerifierCore
    vres = verify_bundle_workflow(
        bundle,
        VerifyOptions(node_config=node_config, min_trust=opts.min_trust, now=resolved_now),
        parse_document_fn=parse_document_fn,
        provider_lookup=provider_lookup,
        state_store=state_store,
    )
    overlay = OverlayBundle(vres.file_bytes, bundle, rejected_paths=vres.oversize_paths)
    val_findings = validate_bundle_workflow(
        overlay,
        ValidationOptions(min_trust=opts.min_trust, check_crosswalk=True),
        parse_document_fn=parse_document_fn,
        fm_schema=fm_schema,
        access_schema=access_schema,
        policy_schema=policy_schema,
        manifest_schema=manifest_schema,
        contract_registry=contract_registry,
        parse_contract_fn=parse_contract_fn,
    )
    verifier = BundleVerifierCore(
        overlay,
        min_trust=opts.min_trust,
        node_config=node_config,
        now=resolved_now,
        provider_lookup=provider_lookup,
        state_store=state_store,
        parse_document_fn=parse_document_fn,
        concept_drift_schema=concept_drift_schema,
        heartbeat_schema=heartbeat_schema,
        observed_profile_schema=observed_profile_schema,
        precomputed_verify_result=vres,
    )

    fail_findings: list[Finding] = []
    if verifier.has_unreadable_concepts:
        fail_findings.append(
            Finding(
                code="ODKN-E001",
                subcode="CONCEPT_UNREADABLE",
                severity=SEVERITY_ERROR,
                path="",
                message="bundle contains unreadable concept Markdown files",
            )
        )
    if verifier.bundle_fail_closed_reason:
        fail_findings.append(
            Finding(
                code="ODKN-E007",
                subcode="BUNDLE_FAIL_CLOSED",
                severity=SEVERITY_ERROR,
                path="index.md",
                message=verifier.bundle_fail_closed_reason,
            )
        )

    for f in [*val_findings, *verifier.bundle_findings]:
        if str(f.severity) == str(SEVERITY_ERROR) or f.subcode in _IPI_SUBCODES:
            fail_findings.append(f)

    all_entries = verifier.list_all_entries()
    for item in all_entries:
        if item.degraded_layers or item.policy_corrupted:
            fail_findings.append(
                Finding(
                    code="ODKN-E007",
                    subcode="DEGRADED_LAYER",
                    severity=SEVERITY_ERROR,
                    concept_id=item.entry.concept_id,
                    path=item.entry.rel_path,
                    message=f"degraded layers on {item.entry.concept_id!r}: {sorted(item.degraded_layers.keys())}",
                )
            )
        for rep in (item.report, item.access_report, item.policy_report):
            if rep is None:
                continue
            for diag in rep.diagnostics:
                if str(diag.severity) == str(SEVERITY_ERROR) or diag.subcode in _IPI_SUBCODES:
                    fail_findings.append(diag)

        # Fail-closed IPI scan on Layer 2/3 JSON leaves, x-* vendor extensions, and ContractField.(field, description).
        if item.access_descriptor is not None:
            fail_findings.extend(
                _check_strings_for_ipi(
                    _iter_string_leaves(item.access_descriptor),
                    path=f".odkn/access/{item.entry.concept_id}.access.json",
                    concept_id=item.entry.concept_id,
                    label="access descriptor",
                )
            )
        if item.governance_hint is not None:
            fail_findings.extend(
                _check_strings_for_ipi(
                    _iter_string_leaves(item.governance_hint),
                    path=f".odkn/policy/{item.entry.concept_id}.policy.json",
                    concept_id=item.entry.concept_id,
                    label="governance hint",
                )
            )
        vendor_exts = extract_vendor_extensions(item.entry.doc.frontmatter)
        if vendor_exts:
            fail_findings.extend(
                _check_strings_for_ipi(
                    _iter_string_leaves(vendor_exts),
                    path=item.entry.rel_path,
                    concept_id=item.entry.concept_id,
                    label="vendor x-* extensions",
                )
            )
        c_fields, _c_diags = extract_concept_contract_fields_workflow(
            overlay,
            item.entry,
            contract_registry,
            parse_contract_fn=parse_contract_fn,
        )
        if c_fields:
            cf_strings = [s for cf in c_fields for s in (cf.field, cf.description) if s]
            fail_findings.extend(
                _check_strings_for_ipi(
                    cf_strings,
                    path=item.entry.rel_path,
                    concept_id=item.entry.concept_id,
                    label="contract fields",
                )
            )

    if fail_findings:
        sort_findings(fail_findings)
        raise CatalogExportError(
            f"bundle {source_hint!r} failed Phase 1 integrity checks ({len(fail_findings)} findings): "
            f"{fail_findings[0].code} {fail_findings[0].message}",
            tuple(fail_findings),
        )

    idx_bytes = vres.file_bytes.get("index.md")
    if idx_bytes is None:
        if overlay.exists("index.md"):
            idx_bytes = overlay.read_bytes("index.md")
        else:
            raise CatalogExportError(f"bundle {source_hint!r} is missing root index.md")
    root_doc = parse_document_fn(idx_bytes)

    slug = validate_bundle_slug(explicit_slug) if explicit_slug else derive_bundle_slug(root_doc.frontmatter, source_hint)
    bundle_id = extract_bundle_id_workflow(idx_bytes, parse_document_fn=parse_document_fn) or slug
    xodkn_root = root_doc.frontmatter.get("x-odkn") if isinstance(root_doc.frontmatter.get("x-odkn"), Mapping) else {}
    base_uri = str(xodkn_root["base_uri"]).strip() if xodkn_root.get("base_uri") else None
    did = str(xodkn_root["did"]).strip() if xodkn_root.get("did") else None

    # Phase 2: Monotonic admission predicate
    admitted: list[tuple[VerifiedConceptView, str]] = []
    admitted_by_rel: dict[str, tuple[VerifiedConceptView, str]] = {}
    admitted_by_cid: dict[str, tuple[VerifiedConceptView, str]] = {}
    tlp_omitted_rels: set[str] = set()
    trust_omitted_rels: set[str] = set()
    tlp_omitted_cids: set[str] = set()
    trust_omitted_cids: set[str] = set()
    admitted_assets: dict[str, str] = {}
    tlp_omitted_raw_assets: set[str] = set()

    for item in all_entries:
        tier_hint, _, _, _ = derive_dataspace_facets(item.access_descriptor, item.governance_hint)
        export_tlp = _compute_export_tlp(item, verifier.bundle_tlp_ceiling, tier_hint)
        exceeds_tlp = tlp_rank(export_tlp) > tlp_rank(opts.max_tlp) or export_tlp == str(TLP_RED)
        if exceeds_tlp:
            tlp_omitted_rels.add(item.entry.rel_path)
            tlp_omitted_cids.add(item.entry.concept_id)
            tlp_omitted_raw_assets.update(item.verified_hashes.keys())
            for _decl, norm in extract_xodkn_local_paths(item.entry.rel_path, item.entry.doc.frontmatter):
                tlp_omitted_raw_assets.add(norm)
            continue

        if not verifier.verify_concept(item.entry.concept_id).ok:
            trust_omitted_rels.add(item.entry.rel_path)
            trust_omitted_cids.add(item.entry.concept_id)
            continue

        admitted.append((item, export_tlp))
        admitted_by_rel[item.entry.rel_path] = (item, export_tlp)
        admitted_by_cid[item.entry.concept_id] = (item, export_tlp)
        admitted_assets.update(item.verified_hashes)

    _collect_nested_frictionless_assets(overlay, admitted_assets, parse_contract_fn)
    tlp_omitted_assets = tlp_omitted_raw_assets - set(admitted_assets.keys())

    return _PreparedBundle(
        slug=slug,
        bundle_id=bundle_id,
        overlay=overlay,
        verifier=verifier,
        root_doc=root_doc,
        base_uri=base_uri,
        did=did,
        admitted=admitted,
        admitted_by_rel=admitted_by_rel,
        admitted_by_cid=admitted_by_cid,
        tlp_omitted_rels=tlp_omitted_rels,
        trust_omitted_rels=trust_omitted_rels,
        tlp_omitted_cids=tlp_omitted_cids,
        trust_omitted_cids=trust_omitted_cids,
        admitted_assets=admitted_assets,
        tlp_omitted_assets=tlp_omitted_assets,
        omitted_tlp_count=len(tlp_omitted_cids),
        omitted_trust_count=len(trust_omitted_cids),
    )


def export_catalog_workflow(
    bundles: Sequence[tuple[str, ReadableBundlePort]],
    writer: AtomicBundleWriterPort,
    opts: CatalogExportOptions,
    *,
    output_dir_label: str = "",
    node_config: NodeTrustConfig,
    parse_document_fn: FrontmatterParserFn,
    parse_contract_fn: ContractParserFn,
    fm_schema: SchemaValidatorFn,
    access_schema: SchemaValidatorFn,
    policy_schema: SchemaValidatorFn,
    manifest_schema: SchemaValidatorFn,
    concept_drift_schema: SchemaValidatorFn,
    heartbeat_schema: SchemaValidatorFn,
    observed_profile_schema: SchemaValidatorFn,
    catalog_export_schema: SchemaValidatorFn,
    contract_registry: ContractAdapterRegistry,
    provider_lookup: ProviderLookupPort,
    state_store: SnapshotStateStorePort,
) -> CatalogExportReport:
    """Compile 1..N ODKN bundles offline into a deterministic, anti-oracle static catalog export."""
    _validate_options(bundles, opts)
    resolved_now = (opts.now or datetime.now(UTC)).astimezone(UTC)
    generated_at = format_rfc3339_utc(resolved_now)

    prepared: list[_PreparedBundle] = []
    seen_slugs: set[str] = set()
    for idx, (source_hint, bundle) in enumerate(bundles):
        explicit_slug = opts.bundle_slugs[idx] if opts.bundle_slugs else None
        pb = _extract_bundle_phase1_and_phase2(
            source_hint,
            bundle,
            explicit_slug,
            opts,
            resolved_now,
            node_config=node_config,
            parse_document_fn=parse_document_fn,
            parse_contract_fn=parse_contract_fn,
            fm_schema=fm_schema,
            access_schema=access_schema,
            policy_schema=policy_schema,
            manifest_schema=manifest_schema,
            concept_drift_schema=concept_drift_schema,
            heartbeat_schema=heartbeat_schema,
            observed_profile_schema=observed_profile_schema,
            contract_registry=contract_registry,
            provider_lookup=provider_lookup,
            state_store=state_store,
        )
        if pb.slug in seen_slugs:
            raise ValueError(f"duplicate bundle_slug {pb.slug!r} across input bundles")
        seen_slugs.add(pb.slug)
        prepared.append(pb)

    prepared.sort(key=lambda b: b.slug)

    total_admitted = sum(len(pb.admitted) for pb in prepared)
    total_omitted_tlp = sum(pb.omitted_tlp_count for pb in prepared)
    total_omitted_trust = sum(pb.omitted_trust_count for pb in prepared)
    if total_admitted == 0 and not opts.allow_empty:
        raise CatalogExportError(
            f"0 concepts admitted across {len(prepared)} bundle(s) "
            f"(omitted_tlp={total_omitted_tlp}, omitted_min_trust={total_omitted_trust}); pass --allow-empty to emit empty catalog"
        )

    bundle_summary_rows: list[dict[str, Any]] = []
    bundle_manifest_entries: list[dict[str, Any]] = []
    node_rows: list[dict[str, Any]] = []
    edge_rows: list[dict[str, Any]] = []
    variable_rows: list[dict[str, Any]] = []
    all_docs_by_key: dict[str, dict[str, Any]] = {}
    all_doc_pack_metas: list[dict[str, Any]] = []
    all_preview_pack_metas: list[dict[str, Any]] = []
    pii_warnings: list[str] = []
    previews_omitted_personal_data = 0
    metadata_only_restricted_tier_concepts = 0

    prepared_by_slug = {b.slug: b for b in prepared}

    # Pre-index crosswalk summaries across all bundles so sibling-bundle datasets inherit crosswalk warnings.
    global_crosswalk_info: dict[
        str,
        tuple[VerifiedConceptView, str, list[str], str | None, str | None, list[str], set[str]],
    ] = {}
    for cw_pb in prepared:
        for cw_item, cw_tlp in cw_pb.admitted:
            cw_fm = cw_item.entry.doc.frontmatter
            if str(cw_fm.get("type") or "").strip().lower() != "crosswalk":
                continue
            non_bij, vf, vt, rule_rels = _inspect_crosswalk_summary(
                cw_pb.overlay,
                cw_item,
                cw_pb.admitted_assets,
                cw_pb.tlp_omitted_rels,
                cw_pb.trust_omitted_rels,
            )
            linked_classes: set[str] = set()
            xodkn_cw = cw_fm.get("x-odkn") if isinstance(cw_fm.get("x-odkn"), Mapping) else {}
            rels_cw = xodkn_cw.get("relations")
            cw_list = [rels_cw] if isinstance(rels_cw, Mapping) else (rels_cw if isinstance(rels_cw, list) else [])
            for rel_e in cw_list:
                if not isinstance(rel_e, Mapping):
                    continue
                target_ref = str(rel_e.get("path") or rel_e.get("ref") or "").strip()
                if not target_ref:
                    continue
                res_t = _resolve_external_or_sibling_target(target_ref, cw_pb, prepared, cw_item.entry.rel_path)
                if res_t and res_t[1]:
                    linked_classes.add(res_t[1])
            global_crosswalk_info[f"{cw_pb.slug}:{cw_item.entry.concept_id}"] = (
                cw_item,
                cw_tlp,
                non_bij,
                vf,
                vt,
                rule_rels,
                linked_classes,
            )

    for pb in prepared:
        root_xodkn = pb.root_doc.frontmatter.get("x-odkn") if isinstance(pb.root_doc.frontmatter.get("x-odkn"), Mapping) else {}
        raw_tmap = root_xodkn.get("type_map")
        root_type_map: dict[str, str] = (
            {str(k).strip().lower(): str(v).strip() for k, v in raw_tmap.items() if isinstance(k, str) and isinstance(v, str)}
            if isinstance(raw_tmap, Mapping)
            else {}
        )
        bundle_doc_items: dict[str, dict[str, Any]] = {}
        bundle_preview_items: dict[str, dict[str, Any]] = {}
        bundle_node_rows: list[dict[str, Any]] = []
        bundle_edge_rows: list[dict[str, Any]] = []
        bundle_variable_rows: list[dict[str, Any]] = []
        bundle_seen_edge_ids: set[str] = set()
        field_cache: dict[tuple[str, str], tuple[str, list[ContractField]]] = {}
        contract_cache: dict[str, tuple[Any, list[ContractField]]] = {}

        def _add_edge(
            src_nk: str,
            edge_kind: str,
            predicate: str,
            target_kind: str,
            target_node_key: str | None,
            target_iri: str | None,
            target_label: str | None,
            *,
            _slug: str = pb.slug,
            _rows: list[dict[str, Any]] = bundle_edge_rows,
            _seen: set[str] = bundle_seen_edge_ids,
        ) -> None:
            eid = build_edge_id(src_nk, edge_kind, predicate, target_node_key, target_iri)
            if eid in _seen:
                return
            _seen.add(eid)
            _rows.append(
                {
                    "edge_id": eid,
                    "bundle_slug": _slug,
                    "source_node_key": src_nk,
                    "edge_kind": edge_kind,
                    "predicate": predicate,
                    "target_kind": target_kind,
                    "target_node_key": target_node_key,
                    "target_iri": target_iri,
                    "target_label": target_label,
                }
            )

        # Pre-index bound Variable concepts in this bundle via guarded asset_reader
        var_bindings_by_key: dict[tuple[str, str, str], tuple[VerifiedConceptView, str, str | None]] = {}

        for item, export_tlp in pb.admitted:
            fm = item.entry.doc.frontmatter
            raw_type_low = str(fm.get("type") or "").strip().lower()
            if raw_type_low == "variable":
                c_rel, _frag = split_variable_resource_ref(item.entry.rel_path, fm.get("resource"))
                if c_rel:
                    if c_rel in pb.tlp_omitted_assets or c_rel in pb.tlp_omitted_rels:
                        _raise_upward_ref(
                            item.entry.rel_path,
                            f"Variable {item.entry.concept_id!r} references restricted contract {c_rel!r}",
                            concept_id=item.entry.concept_id,
                        )
                    if c_rel in pb.admitted_assets:
                        a_reader = _make_asset_reader(
                            pb.overlay, pb.admitted_assets, pb.tlp_omitted_assets, item.entry.rel_path
                        )
                        resolved_c, matched_field = resolve_variable_binding_workflow(
                            pb.overlay,
                            item.entry,
                            contract_registry,
                            parse_contract_fn=parse_contract_fn,
                            asset_reader=a_reader,
                            contract_cache=contract_cache,
                        )
                        if resolved_c and matched_field is not None:
                            class_nk: str | None = None
                            xodkn_v = fm.get("x-odkn") if isinstance(fm.get("x-odkn"), Mapping) else {}
                            rels_v = xodkn_v.get("relations")
                            rel_list = [rels_v] if isinstance(rels_v, Mapping) else (rels_v if isinstance(rels_v, list) else [])
                            for rel_e in rel_list:
                                if not isinstance(rel_e, Mapping):
                                    continue
                                target_ref = str(rel_e.get("path") or rel_e.get("ref") or "").strip()
                                if not target_ref:
                                    continue
                                res_t = _resolve_external_or_sibling_target(target_ref, pb, prepared, item.entry.rel_path)
                                if res_t and res_t[1]:
                                    t_slug, t_cid = res_t[1].split(":", 1)
                                    t_pb = prepared_by_slug.get(t_slug)
                                    if t_pb is not None and t_cid in t_pb.admitted_by_cid:
                                        tv, t_tlp = t_pb.admitted_by_cid[t_cid]
                                        if (
                                            str(tv.entry.doc.frontmatter.get("type") or "").strip().lower() == "classification"
                                            and tlp_rank(t_tlp) <= tlp_rank(export_tlp)
                                        ):
                                            class_nk = res_t[1]
                                            break
                            var_bindings_by_key[(resolved_c, matched_field.resource, matched_field.field)] = (
                                item,
                                export_tlp,
                                class_nk,
                            )

        # Build nodes, edges, variables, docs, and previews per admitted concept
        admitted_rels_set = set(pb.admitted_by_rel.keys())
        for item, export_tlp in pb.admitted:
            cid = item.entry.concept_id
            rel_path = item.entry.rel_path
            node_key = f"{pb.slug}:{cid}"
            fm = item.entry.doc.frontmatter
            xodkn = fm.get("x-odkn") if isinstance(fm.get("x-odkn"), Mapping) else {}

            _check_okf_path_fields(fm, rel_path, pb)

            tier_hint, access_kinds_pipe, auth_schemes_pipe, has_odrl_policy = derive_dataspace_facets(
                item.access_descriptor, item.governance_hint
            )
            is_restricted_tier = tier_hint in ("L2", "L3")
            if is_restricted_tier:
                metadata_only_restricted_tier_concepts += 1

            access_kinds_tuple = tuple(k for k in access_kinds_pipe.split("|") if k)
            access_rights = derive_access_rights(export_tlp, tier_hint, access_kinds=access_kinds_tuple)
            allow_llm = (
                export_tlp == str(TLP_CLEAR)
                and not is_restricted_tier
                and bool(item.allow_external_llm_context)
            )

            # Surface 6: Scrub Markdown links outside fences
            scrubbed_body, md_links = scrub_or_check_markdown_links(
                item.entry.doc.body,
                rel_path,
                admitted_md_paths=admitted_rels_set,
                tlp_omitted_paths=pb.tlp_omitted_rels,
                trust_omitted_paths=pb.trust_omitted_rels,
                strip_toc_list_items=False,
            )
            for target_rel, label in md_links:
                t_view, _ = pb.admitted_by_rel[target_rel]
                _add_edge(
                    node_key,
                    "markdown_link",
                    "okf:references",
                    "internal",
                    f"{pb.slug}:{t_view.entry.concept_id}",
                    None,
                    label or None,
                )

            # Surface 5: Filter frontmatter arrays and emit Surface 4 edges
            scrubbed_dists_raw = _filter_frontmatter_entries(xodkn.get("distributions"), rel_path, pb)
            scrubbed_contracts = _filter_frontmatter_entries(xodkn.get("contracts"), rel_path, pb)
            _filter_frontmatter_entries(xodkn.get("metadata"), rel_path, pb)

            for sec_name, edge_kind, default_pred in (
                ("relations", "relation", "skos:related"),
                ("lineage", "lineage", "prov:wasDerivedFrom"),
                ("in_series", "in_series", "dcat:inSeries"),
            ):
                sec_items = _filter_frontmatter_entries(xodkn.get(sec_name), rel_path, pb)
                for se in sec_items:
                    pred = str(se.get("predicate") or se.get("relation") or default_pred)
                    target_str = str(se.get("path") or se.get("ref") or "").strip()
                    if not target_str:
                        continue
                    res_t = _resolve_external_or_sibling_target(target_str, pb, prepared, rel_path)
                    if res_t is None:
                        continue
                    tkind, tnk, tiri = res_t
                    tlabel = str(se.get("label") or se.get("title") or "") or None
                    _add_edge(node_key, edge_kind, pred, tkind, tnk, tiri, tlabel)

            # Frontmatter sources[] -> edge_kind = "source", predicate = "dct:source"
            raw_sources = fm.get("sources")
            sources_list = raw_sources if isinstance(raw_sources, list) else ([raw_sources] if isinstance(raw_sources, (str, Mapping)) else [])
            for src_entry in sources_list:
                if isinstance(src_entry, str) and src_entry.strip():
                    s_ref = src_entry.strip()
                    s_label = None
                elif isinstance(src_entry, Mapping):
                    s_ref = str(
                        src_entry.get("path")
                        or src_entry.get("ref")
                        or src_entry.get("url")
                        or src_entry.get("uri")
                        or ""
                    ).strip()
                    s_label = str(src_entry.get("title") or src_entry.get("label") or "") or None
                else:
                    continue
                if not s_ref:
                    continue
                res_t = _resolve_external_or_sibling_target(s_ref, pb, prepared, rel_path)
                if res_t is not None:
                    _add_edge(node_key, "source", "dct:source", res_t[0], res_t[1], res_t[2], s_label)

            # superseded_by
            sup_by = fm.get("superseded_by")
            if isinstance(sup_by, str) and sup_by.strip():
                res_t = _resolve_external_or_sibling_target(sup_by.strip(), pb, prepared, rel_path)
                if res_t is not None:
                    _add_edge(node_key, "superseded_by", "dct:isReplacedBy", res_t[0], res_t[1], res_t[2], None)

            # Observed profile (suppressed on L2/L3; Surface 8 rule_ref scrubbed on L0/L1/unset)
            if is_restricted_tier:
                sanitized_profile: dict[str, Any] | None = None
                profile_rule_rels: list[str] = []
            else:
                sanitized_profile, profile_rule_rels = _scrub_observed_profile_rule_refs(
                    item.report.observed_attestation,
                    rel_path,
                    cid,
                    pb.tlp_omitted_rels,
                    pb.trust_omitted_rels,
                )
            for rr in profile_rule_rels:
                if rr in pb.admitted_by_rel:
                    rv, _ = pb.admitted_by_rel[rr]
                    _add_edge(
                        node_key,
                        "rule_ref",
                        "odkn:governedByRule",
                        "internal",
                        f"{pb.slug}:{rv.entry.concept_id}",
                        None,
                        None,
                    )

            # Crosswalk rule_ref edges
            if node_key in global_crosswalk_info:
                _, _, _, _, _, cw_rule_rels, _ = global_crosswalk_info[node_key]
                for rr in cw_rule_rels:
                    if rr in pb.admitted_by_rel:
                        rv, _ = pb.admitted_by_rel[rr]
                        _add_edge(
                            node_key,
                            "rule_ref",
                            "odkn:governedByRule",
                            "internal",
                            f"{pb.slug}:{rv.entry.concept_id}",
                            None,
                            None,
                        )

            # Layer 2/3 & distributions allowlist sanitization
            s_acc, s_gov, s_dists = sanitize_doc_layers(
                item.access_descriptor,
                item.governance_hint,
                scrubbed_dists_raw,
                is_restricted_tier=is_restricted_tier,
            )

            # Contract fields & catalog_variables (with monotonic TLP reverse-join bound)
            a_reader = _make_asset_reader(pb.overlay, pb.admitted_assets, pb.tlp_omitted_assets, rel_path)
            concept_fields, _ = extract_concept_contract_fields_workflow(
                pb.overlay,
                item.entry,
                contract_registry,
                parse_contract_fn=parse_contract_fn,
                asset_reader=a_reader,
            )
            contract_standards: dict[str, str] = {}
            for sec_k in ("contracts", "metadata"):
                raw_sec = xodkn.get(sec_k)
                sec_list = [raw_sec] if isinstance(raw_sec, Mapping) else (raw_sec if isinstance(raw_sec, list) else [])
                for ce in sec_list:
                    if isinstance(ce, Mapping) and isinstance(ce.get("path"), str) and ce["path"].strip():
                        try:
                            c_norm = resolve_bundle_path(rel_path, ce["path"].strip())
                        except ValueError:
                            continue
                        std = str(ce.get("standard") or "").strip()
                        if std and c_norm not in contract_standards:
                            contract_standards[c_norm] = std

            owner_var_rows: list[dict[str, Any]] = []
            contract_types_by_field: dict[str, str] = {}
            referenced_classes: set[str] = set()
            owner_sec = SecurityClassification(
                effective_tlp=export_tlp,
                restricted=False,
                allow_external_llm_context=allow_llm,
            )
            for cf in sorted(concept_fields, key=lambda f: (f.contract_path, f.resource, f.field)):
                contract_types_by_field[cf.field] = cf.raw_type
                std_label = contract_standards.get(cf.contract_path, "contract")
                bound = var_bindings_by_key.get((cf.contract_path, cf.resource, cf.field))
                var_nk: str | None = None
                var_title = ""
                class_nk: str | None = None
                var_eff_tlp = export_tlp
                if bound is not None:
                    b_view, b_tlp, b_class = bound
                    if tlp_rank(b_tlp) <= tlp_rank(export_tlp):
                        var_nk = f"{pb.slug}:{b_view.entry.concept_id}"
                        var_title = str(b_view.entry.doc.frontmatter.get("title") or "")
                        class_nk = b_class
                        if class_nk:
                            referenced_classes.add(class_nk)
                        joined_sec = owner_sec.join(
                            SecurityClassification(
                                effective_tlp=b_tlp,
                                restricted=False,
                                allow_external_llm_context=b_view.allow_external_llm_context,
                            )
                        )
                        var_eff_tlp = joined_sec.effective_tlp or export_tlp
                        _add_edge(
                            node_key,
                            "variable_binding",
                            "odkn:hasVariable",
                            "internal",
                            var_nk,
                            None,
                            cf.field,
                        )
                vrow = {
                    "variable_row_key": build_variable_row_key(pb.slug, cid, cf.contract_path, cf.resource, cf.field),
                    "bundle_slug": pb.slug,
                    "owner_node_key": node_key,
                    "owner_concept_id": cid,
                    "contract_path": cf.contract_path,
                    "contract_standard": std_label,
                    "resource_name": cf.resource,
                    "field_name": cf.field,
                    "field_type": cf.raw_type,
                    "required": bool(cf.required),
                    "title": var_title,
                    "description": cf.description,
                    "variable_node_key": var_nk,
                    "classification_node_key": class_nk,
                    "effective_tlp": var_eff_tlp,
                }
                owner_var_rows.append(vrow)
                bundle_variable_rows.append(vrow)

            # Surface 7: Synthesize schema markdown with monotonic TLP servable entries & two-arg relation_filter
            monotonic_entries = [
                v for v, v_tlp in pb.admitted if tlp_rank(v_tlp) <= tlp_rank(export_tlp)
            ]

            synth_md, _, _ = synthesize_concept_schema_markdown_workflow(
                pb.overlay,
                item,
                monotonic_entries,
                contract_registry,
                parse_contract_fn=parse_contract_fn,
                asset_reader=a_reader,
                field_cache=field_cache,
                require_verified=True,
                relation_filter=_make_variable_relation_filter(pb, export_tlp),
            )

            # Inline rollups on odkn_category == "data" (monotonic TLP guarded)
            odkn_cat = _resolve_odkn_category(fm, root_type_map)
            inline_variables: list[dict[str, Any]] = []
            inline_crosswalk_warnings: list[dict[str, Any]] = []
            inline_rules: list[dict[str, Any]] = []
            if odkn_cat == "data":
                inline_variables = list(owner_var_rows)
                # Direct classification & rule links from dataset relations (same or sibling bundle)
                for erow in bundle_edge_rows:
                    if erow["source_node_key"] == node_key and erow["target_node_key"]:
                        ts, tcid = erow["target_node_key"].split(":", 1)
                        t_pb = prepared_by_slug.get(ts)
                        if t_pb is not None and tcid in t_pb.admitted_by_cid:
                            tv, t_tlp = t_pb.admitted_by_cid[tcid]
                            ttype = str(tv.entry.doc.frontmatter.get("type") or "").strip().lower()
                            if ttype == "classification" and tlp_rank(t_tlp) <= tlp_rank(export_tlp):
                                referenced_classes.add(erow["target_node_key"])
                            elif ttype == "rule" and tlp_rank(t_tlp) <= tlp_rank(export_tlp):
                                inline_rules.append(
                                    {
                                        "rule_node_key": erow["target_node_key"],
                                        "title": str(tv.entry.doc.frontmatter.get("title") or tcid),
                                    }
                                )
                # Deduplicate inline_rules
                seen_r: set[str] = set()
                dedup_rules: list[dict[str, Any]] = []
                for ir in sorted(inline_rules, key=lambda r: r["rule_node_key"]):
                    if ir["rule_node_key"] not in seen_r:
                        seen_r.add(ir["rule_node_key"])
                        dedup_rules.append(ir)
                inline_rules = dedup_rules

                # Crosswalk warnings linked to any referenced Classification across all bundles (monotonic TLP)
                for cw_nk, (cw_view, cw_tlp, non_bij, vf, vt, _rrs, cw_classes) in sorted(global_crosswalk_info.items()):
                    if not non_bij or tlp_rank(cw_tlp) > tlp_rank(export_tlp):
                        continue
                    matched_cls = sorted(referenced_classes & cw_classes)
                    if matched_cls:
                        inline_crosswalk_warnings.append(
                            {
                                "crosswalk_node_key": cw_nk,
                                "title": str(cw_view.entry.doc.frontmatter.get("title") or cw_view.entry.concept_id),
                                "classification_node_key": matched_cls[0],
                                "non_bijective_cardinalities": non_bij,
                                "valid_from": vf,
                                "valid_to": vt,
                            }
                        )

            # Local CSV preview extraction (gated on L2/L3 and has_personal_data)
            has_personal_data = bool(
                isinstance(item.governance_hint, Mapping)
                and isinstance(item.governance_hint.get("client_guardrails"), Mapping)
                and item.governance_hint["client_guardrails"].get("has_personal_data") is True
            )
            if opts.max_preview_rows > 0 and not is_restricted_tier:
                first_csv_rel: str | None = None
                for d in scrubbed_dists_raw:
                    if is_csv_distribution(d):
                        try:
                            cand_rel = resolve_bundle_path(rel_path, str(d["path"]).strip())
                        except ValueError:
                            continue
                        if cand_rel in pb.admitted_assets and pb.overlay.exists(cand_rel):
                            first_csv_rel = cand_rel
                            break
                if first_csv_rel is not None:
                    if has_personal_data:
                        previews_omitted_personal_data += 1
                    else:
                        prev_item = _extract_local_csv_preview(
                            pb.overlay,
                            node_key,
                            first_csv_rel,
                            pb.admitted_assets[first_csv_rel],
                            opts.max_preview_rows,
                            contract_types_by_field,
                            pii_warnings,
                        )
                        if prev_item is not None:
                            bundle_preview_items[node_key] = prev_item

            # Build Tier 2 doc item
            labels_raw = xodkn.get("labels")
            labels = normalize_yaml_value(labels_raw) if isinstance(labels_raw, Mapping) else {}
            comp_raw = xodkn.get("computation")
            computation = normalize_yaml_value(comp_raw) if isinstance(comp_raw, Mapping) else None

            doc_item = {
                "node_key": node_key,
                "bundle_slug": pb.slug,
                "concept_id": cid,
                "markdown_body": scrubbed_body,
                "labels": labels,
                "distributions": s_dists,
                "contracts": scrubbed_contracts,
                "access_descriptor": s_acc,
                "governance_hint": s_gov,
                "observed_profile": sanitized_profile,
                "synthesized_schema_markdown": synth_md,
                "extensions": extract_vendor_extensions(fm),
                "code_blocks": extract_fenced_code_blocks(scrubbed_body),
                "computation": computation,
                "attributions": [a.to_dict() for a in item.report.verified_attributions],
                "inline_variables": inline_variables,
                "inline_crosswalk_warnings": inline_crosswalk_warnings,
                "inline_rules": inline_rules,
            }
            bundle_doc_items[node_key] = doc_item
            all_docs_by_key[node_key] = doc_item

            # Build Tier 1 catalog_nodes row (pack paths populated right after packing)
            t_start, t_end, periodicity, bw, bs, be, bn = _extract_coverage(
                fm,
                sanitized_profile,
                allow_drift_fallback=not is_restricted_tier,
            )
            primary_media: str | None = None
            for d in scrubbed_dists_raw:
                if d.get("media_type"):
                    primary_media = str(d["media_type"])
                    break

            bundle_node_rows.append(
                {
                    "node_key": node_key,
                    "bundle_slug": pb.slug,
                    "concept_id": cid,
                    "rel_path": rel_path,
                    "title": str(fm.get("title") or cid),
                    "summary": extract_summary(fm, scrubbed_body),
                    "okf_type": str(fm.get("type") or ""),
                    "odkn_category": odkn_cat,
                    "status": str(fm.get("status") or "active"),
                    "effective_tlp": export_tlp,
                    "access_rights": access_rights,
                    "access_tier_hint": tier_hint,
                    "access_kinds_pipe": access_kinds_pipe,
                    "auth_schemes_pipe": auth_schemes_pipe,
                    "has_odrl_policy": has_odrl_policy,
                    "allow_external_llm_context": allow_llm,
                    "trust_tier": str(item.report.trust_tier),
                    "crypto_tier": str(item.report.crypto_tier),
                    "crypto_verified": bool(item.report.crypto_verified),
                    "origin_verified": bool(item.report.origin_verified),
                    "primary_signer_role": item.primary_signer_role,
                    "primary_signer_subject": item.primary_signer_subject,
                    "is_stale": bool(item.report.is_stale),
                    "drift_status": str(item.report.drift_status),
                    "primary_media_type": primary_media,
                    "temporal_start": t_start,
                    "temporal_end": t_end,
                    "periodicity": periodicity,
                    "bbox_west": bw,
                    "bbox_south": bs,
                    "bbox_east": be,
                    "bbox_north": bn,
                    "tags_pipe": _extract_non_tlp_tags_pipe(fm),
                    "doc_pack": "",
                    "preview_pack": None,
                }
            )

        # Pack docs and previews for this bundle
        doc_packs, doc_key_to_pack = pack_items_by_size(bundle_doc_items, pb.slug, "docs")
        for rel_p, raw_b, meta in doc_packs:
            writer.write_bytes_atomic(rel_p, raw_b)
            all_doc_pack_metas.append(meta)

        prev_packs, prev_key_to_pack = pack_items_by_size(bundle_preview_items, pb.slug, "previews")
        for rel_p, raw_b, meta in prev_packs:
            writer.write_bytes_atomic(rel_p, raw_b)
            all_preview_pack_metas.append(meta)

        for nrow in bundle_node_rows:
            nk = nrow["node_key"]
            nrow["doc_pack"] = doc_key_to_pack[nk]
            nrow["preview_pack"] = prev_key_to_pack.get(nk)

        # Surface 3: Root index.md overview_markdown & anti-oracle exported_tlp_ceiling
        overview_md, _ = scrub_or_check_markdown_links(
            pb.root_doc.body,
            "index.md",
            admitted_md_paths=admitted_rels_set,
            tlp_omitted_paths=pb.tlp_omitted_rels,
            trust_omitted_paths=pb.trust_omitted_rels,
            strip_toc_list_items=True,
        )
        bundle_exported_tlp = max(
            (et for _, et in pb.admitted),
            key=tlp_rank,
            default=str(TLP_CLEAR),
        )
        b_title = str(pb.root_doc.frontmatter.get("title") or pb.slug)
        b_desc = str(pb.root_doc.frontmatter.get("description") or "")

        bundle_summary_rows.append(
            {
                "bundle_slug": pb.slug,
                "bundle_id": pb.bundle_id,
                "title": b_title,
                "description": b_desc,
                "okf_version": SCHEMA_VERSION,
                "did": pb.did,
                "base_uri": pb.base_uri,
                "exported_tlp_ceiling": bundle_exported_tlp,
                "min_trust_applied": opts.min_trust,
                "concept_count": len(bundle_node_rows),
                "variable_count": len(bundle_variable_rows),
                "edge_count": len(bundle_edge_rows),
                "snapshot_valid_end": pb.verifier.snapshot_valid_end,
                "last_drift_run_at": pb.verifier.drift_heartbeat_at,
                "git_main_sha": pb.verifier.drift_git_main_sha,
            }
        )
        bundle_manifest_entries.append(
            {
                "bundle_slug": pb.slug,
                "bundle_id": pb.bundle_id,
                "title": b_title,
                "overview_markdown": overview_md,
                "concept_count": len(bundle_node_rows),
                "snapshot_valid_end": pb.verifier.snapshot_valid_end,
            }
        )

        node_rows.extend(bundle_node_rows)
        edge_rows.extend(bundle_edge_rows)
        variable_rows.extend(bundle_variable_rows)

    # Sort Tier 1 tables deterministically
    bundle_summary_rows.sort(key=lambda r: r["bundle_slug"])
    node_rows.sort(key=lambda r: (r["bundle_slug"], r["concept_id"]))
    edge_rows.sort(key=lambda r: (r["bundle_slug"], r["source_node_key"], r["edge_kind"], r["predicate"], r["edge_id"]))
    variable_rows.sort(key=lambda r: (r["bundle_slug"], r["owner_concept_id"], r["contract_path"], r["resource_name"], r["field_name"]))

    manifest_exported_tlp = max(
        (r["exported_tlp_ceiling"] for r in bundle_summary_rows),
        key=tlp_rank,
        default=str(TLP_CLEAR),
    )

    # Write Tier 1 tables/*.ndjson (and optional *.csv)
    table_data: dict[str, list[dict[str, Any]]] = {
        "bundle_summaries": bundle_summary_rows,
        "catalog_nodes": node_rows,
        "catalog_edges": edge_rows,
        "catalog_variables": variable_rows,
    }
    tables_meta: dict[str, dict[str, Any]] = {}
    for tname, rows in table_data.items():
        ndjson_rel = f"tables/{tname}.ndjson"
        ndjson_bytes = serialize_ndjson_rows(rows)
        writer.write_bytes_atomic(ndjson_rel, ndjson_bytes)
        csv_rel: str | None = None
        csv_sha: str | None = None
        if opts.emit_csv:
            csv_rel = f"tables/{tname}.csv"
            csv_bytes = serialize_csv_rows(rows, TABLE_SCHEMAS[tname])
            writer.write_bytes_atomic(csv_rel, csv_bytes)
            csv_sha = sha256_hex(csv_bytes)
        tables_meta[tname] = {
            "ndjson": ndjson_rel,
            "csv": csv_rel,
            "sha256": sha256_hex(ndjson_bytes),
            "csv_sha256": csv_sha,
            "rows": len(rows),
        }

    # Write discovery/ files
    jsonld_files, jsonld_meta = render_catalog_jsonld(bundle_summary_rows, node_rows, all_docs_by_key, generated_at)
    for rel_p, raw_b in sorted(jsonld_files.items()):
        writer.write_bytes_atomic(rel_p, raw_b)

    wk_bytes, wk_meta = render_well_known_odkn(bundle_summary_rows, generated_at, manifest_exported_tlp)
    writer.write_bytes_atomic("discovery/.well-known/odkn.json", wk_bytes)

    llms_bytes, llms_meta = render_llms_txt(bundle_summary_rows, node_rows)
    writer.write_bytes_atomic("discovery/llms.txt", llms_bytes)

    llms_full_files, llms_full_meta = render_llms_full_txt(bundle_summary_rows, node_rows, all_docs_by_key)
    for rel_p, raw_b in sorted(llms_full_files.items()):
        writer.write_bytes_atomic(rel_p, raw_b)

    manifest = {
        "catalog_format_version": CATALOG_FORMAT_VERSION,
        "okf_schema_version": SCHEMA_VERSION,
        "odkn_version": ODKN_VERSION,
        "generated_at": generated_at,
        "max_tlp": opts.max_tlp,
        "exported_tlp_ceiling": manifest_exported_tlp,
        "min_trust": opts.min_trust,
        "bundles": bundle_manifest_entries,
        "table_schemas": TABLE_SCHEMAS,
        "tables": tables_meta,
        "packs": {
            "docs": all_doc_pack_metas,
            "previews": all_preview_pack_metas,
        },
        "discovery": {
            "catalog_jsonld": jsonld_meta,
            "well_known_odkn": wk_meta,
            "llms_txt": llms_meta,
            "llms_full_txt": llms_full_meta,
        },
    }

    schema_err = catalog_export_schema(manifest)
    if schema_err is not None:
        raise CatalogExportError(f"catalog_manifest.json failed schema self-validation: {schema_err}")

    manifest_bytes = (canonical_json_dumps(manifest) + "\n").encode("utf-8")
    writer.write_bytes_atomic("catalog_manifest.json", manifest_bytes)

    return CatalogExportReport(
        catalog_format_version=CATALOG_FORMAT_VERSION,
        generated_at=generated_at,
        output_dir=output_dir_label,
        manifest_sha256=sha256_hex(manifest_bytes),
        bundles_processed=len(prepared),
        exported_concepts=len(node_rows),
        omitted_tlp=total_omitted_tlp,
        omitted_min_trust=total_omitted_trust,
        metadata_only_restricted_tier_concepts=metadata_only_restricted_tier_concepts,
        previews_omitted_personal_data=previews_omitted_personal_data,
        pii_warnings=tuple(sorted(pii_warnings)),
    )
