"""Deterministic Crosswalk CSV and Variable contract-binding validator (ODKN-E013 / ODKN-W015)."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from .contracts import (
    ContractAdapterRegistry,
    ContractField,
    ContractParseError,
    ContractSchemaAdapter,
    default_contract_registry,
    parse_contract_bytes,
)
from .models import SEVERITY_ERROR, SEVERITY_WARNING, Finding, sort_findings
from .okf import BundleFS, ConceptEntry, parse_timestamp, resolve_bundle_path, walk_concepts
from .validator import scan_ipi

REQUIRED_CROSSWALK_COLUMNS = ("source_code", "target_code", "valid_from", "valid_to", "cardinality")
VALID_CARDINALITIES = frozenset({"1:1", "1:N", "N:1", "M:N", "1:0", "0:1"})
WEIGHT_TOLERANCE = Decimal("1e-6")
_PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$")
_FORMULA_PREFIXES = ("=", "+", "@", "\t", "\r")

DEFAULT_CROSSWALK_MAX_ROWS = 200_000
DEFAULT_CROSSWALK_MAX_BYTES = 10 << 20


@dataclass(frozen=True)
class _IntervalRow:
    row_num: int
    source_code: str
    target_code: str
    start: datetime
    end: datetime | None  # None represents +infinity
    cardinality: str
    weight: Decimal | None
    has_weight: bool
    weight_valid: bool


def _is_csv_distribution(dist: dict[str, Any]) -> bool:
    path_val = dist.get("path")
    if not isinstance(path_val, str) or not path_val.strip():
        return False
    if path_val.strip().startswith(("http://", "https://")):
        return False
    media = str(dist.get("media_type") or "").lower().strip()
    if media == "text/csv":
        return True
    return path_val.strip().lower().endswith(".csv")


def iter_local_csv_distributions(concept: ConceptEntry) -> list[str]:
    """Return local CSV distribution paths declared in x-odkn.distributions[]."""
    xodkn = concept.doc.frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return []
    raw_dists = xodkn.get("distributions")
    dists = [raw_dists] if isinstance(raw_dists, dict) else (raw_dists if isinstance(raw_dists, list) else [])
    out: list[str] = []
    for d in dists:
        if isinstance(d, dict) and _is_csv_distribution(d):
            out.append(str(d["path"]).strip())
    return out


def _is_formula_cell(val: str) -> bool:
    if not val:
        return False
    if val.startswith(_FORMULA_PREFIXES):
        return True
    if val.startswith("-"):
        return _PURE_NEGATIVE_NUMBER_RE.match(val) is None
    return False


def _intervals_overlap(a_start: datetime, a_end: datetime | None, b_start: datetime, b_end: datetime | None) -> bool:
    # Half-open intervals [a_start, a_end) and [b_start, b_end)
    if a_end is not None and a_end <= b_start:
        return False
    if b_end is not None and b_end <= a_start:
        return False
    return True


def _check_non_overlap(
    rows: list[_IntervalRow],
    *,
    concept_id: str,
    csv_rel: str,
    label: str,
) -> list[Finding]:
    findings: list[Finding] = []
    ordered = sorted(rows, key=lambda r: (r.start, r.row_num))
    for idx in range(len(ordered) - 1):
        cur = ordered[idx]
        nxt = ordered[idx + 1]
        if _intervals_overlap(cur.start, cur.end, nxt.start, nxt.end):
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_OVERLAP",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=csv_rel,
                    message=f"overlapping temporal intervals for {label} (rows {cur.row_num} and {nxt.row_num})",
                )
            )
    return findings


def _sweep_line_weights(
    src_rows: list[_IntervalRow],
    *,
    concept_id: str,
    csv_rel: str,
    source_label: str,
) -> list[Finding]:
    """O(N log N) sweep-line weight conservation check on 1:N / M:N active sub-intervals."""
    findings: list[Finding] = []
    split_rows = [r for r in src_rows if r.cardinality in ("1:N", "M:N")]
    if not split_rows:
        return findings

    # Collect unique sorted finite boundary timestamps
    boundaries = sorted({r.start for r in split_rows} | {r.end for r in split_rows if r.end is not None})
    has_unbounded = any(r.end is None for r in split_rows)

    # Build elementary sub-intervals [b_i, b_{i+1}) plus [b_last, +inf) if needed
    segments: list[tuple[datetime, datetime | None]] = []
    for i in range(len(boundaries) - 1):
        if boundaries[i] < boundaries[i + 1]:
            segments.append((boundaries[i], boundaries[i + 1]))
    if has_unbounded and boundaries:
        segments.append((boundaries[-1], None))

    # Events sorted by start time for sweep-line scan
    # Sort split_rows by start; maintain active list (bounded by active fan-out)
    ordered = sorted(split_rows, key=lambda r: r.start)
    cursor = 0
    active: list[_IntervalRow] = []
    warned_missing = False

    for seg_start, _seg_end in segments:
        while cursor < len(ordered) and ordered[cursor].start <= seg_start:
            active.append(ordered[cursor])
            cursor += 1
        active = [r for r in active if r.end is None or r.end > seg_start]
        if not active:
            continue

        with_weight = [r for r in active if r.has_weight]
        without_weight = [r for r in active if not r.has_weight]

        if with_weight and without_weight:
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_WEIGHT_PARTIAL",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=csv_rel,
                    message=(
                        f"partial weights on active sub-interval starting {seg_start.isoformat()} "
                        f"for {source_label} (rows {[r.row_num for r in active]})"
                    ),
                )
            )
            continue

        if not with_weight:
            if not warned_missing:
                warned_missing = True
                findings.append(
                    Finding(
                        code="ODKN-W015",
                        subcode="CROSSWALK_WEIGHT_MISSING",
                        severity=SEVERITY_WARNING,
                        concept_id=concept_id,
                        path=csv_rel,
                        message=(
                            f"1:N/M:N rows omit weight column values for {source_label} "
                            f"(row {active[0].row_num})"
                        ),
                    )
                )
            continue

        if any(not r.weight_valid or r.weight is None for r in with_weight):
            # Individual invalid weight already reported per-row
            continue

        total = sum((r.weight for r in with_weight if r.weight is not None), Decimal("0"))
        if abs(total - Decimal("1")) > WEIGHT_TOLERANCE:
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_WEIGHT_SUM_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=concept_id,
                    path=csv_rel,
                    message=(
                        f"weight sum {total} != 1.0 (±1e-6) on active sub-interval starting "
                        f"{seg_start.isoformat()} for {source_label} (rows {[r.row_num for r in with_weight]})"
                    ),
                )
            )
    return findings


def validate_crosswalk_csv(
    bundle: BundleFS,
    concept: ConceptEntry,
    csv_rel: str,
    *,
    max_rows: int = DEFAULT_CROSSWALK_MAX_ROWS,
    max_bytes: int = DEFAULT_CROSSWALK_MAX_BYTES,
) -> list[Finding]:
    """Validate a single Crosswalk concept's local CSV file deterministically."""
    cid = concept.concept_id
    if not bundle.exists(csv_rel):
        return [
            Finding(
                code="ODKN-E013",
                subcode="CROSSWALK_FILE_MISSING",
                severity=SEVERITY_ERROR,
                concept_id=cid,
                path=csv_rel,
                message=f"local crosswalk CSV {csv_rel!r} not found in bundle",
            )
        ]

    raw = bundle.read_bytes(csv_rel)
    if len(raw) > max_bytes:
        return [
            Finding(
                code="ODKN-E013",
                subcode="CROSSWALK_CAP_EXCEEDED",
                severity=SEVERITY_ERROR,
                concept_id=cid,
                path=csv_rel,
                message=f"crosswalk CSV exceeds byte cap ({len(raw)} > {max_bytes} bytes)",
            )
        ]

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return [
            Finding(
                code="ODKN-E013",
                subcode="CROSSWALK_ROW_MALFORMED",
                severity=SEVERITY_ERROR,
                concept_id=cid,
                path=csv_rel,
                message="crosswalk CSV is not valid UTF-8",
            )
        ]

    findings: list[Finding] = []
    reader = csv.DictReader(io.StringIO(text, newline=""))
    fieldnames = reader.fieldnames or []
    missing_cols = [c for c in REQUIRED_CROSSWALK_COLUMNS if c not in fieldnames]
    if missing_cols:
        findings.append(
            Finding(
                code="ODKN-E013",
                subcode="CROSSWALK_COLUMNS_MISSING",
                severity=SEVERITY_ERROR,
                concept_id=cid,
                path=csv_rel,
                message=f"crosswalk CSV missing required columns: {', '.join(missing_cols)}",
            )
        )
        return findings

    has_weight_col = "weight" in fieldnames
    has_rule_ref_col = "rule_ref" in fieldnames
    checked_rule_refs: set[str] = set()

    pair_groups: dict[tuple[str, str], list[_IntervalRow]] = {}
    src_groups: dict[str, list[_IntervalRow]] = {}
    row_count = 0

    for row_num, row in enumerate(reader, start=2):
        row_count += 1
        if row_count > max_rows:
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_CAP_EXCEEDED",
                    severity=SEVERITY_ERROR,
                    concept_id=cid,
                    path=csv_rel,
                    message=f"crosswalk CSV exceeds row cap ({max_rows} rows)",
                )
            )
            return findings

        # Ragged CSV row detection (overflow None key or missing column values)
        if None in row or any(row.get(col) is None for col in REQUIRED_CROSSWALK_COLUMNS):
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_ROW_MALFORMED",
                    severity=SEVERITY_ERROR,
                    concept_id=cid,
                    path=csv_rel,
                    message=f"row {row_num} has mismatched column count",
                )
            )
            continue

        # Scan all cells for IPI and CSV formula prefixes without echoing raw values
        for col_name, cell_val in row.items():
            if not isinstance(col_name, str) or not isinstance(cell_val, str):
                continue
            if scan_ipi(cell_val):
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="CROSSWALK_IPI_DETECTED",
                        severity=SEVERITY_ERROR,
                        concept_id=cid,
                        path=csv_rel,
                        message=f"IPI detected in CSV cell (row {row_num}, column {col_name!r})",
                    )
                )
            if _is_formula_cell(cell_val):
                findings.append(
                    Finding(
                        code="ODKN-W015",
                        subcode="CROSSWALK_FORMULA_CELL",
                        severity=SEVERITY_WARNING,
                        concept_id=cid,
                        path=csv_rel,
                        message=f"formula-like CSV cell prefix detected (row {row_num}, column {col_name!r})",
                    )
                )

        src_code = (row.get("source_code") or "").strip()
        tgt_code = (row.get("target_code") or "").strip()
        vf_raw = (row.get("valid_from") or "").strip()
        vt_raw = (row.get("valid_to") or "").strip()
        card = (row.get("cardinality") or "").strip()

        row_ok = True
        if card not in VALID_CARDINALITIES:
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_CARDINALITY_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=cid,
                    path=csv_rel,
                    message=f"row {row_num} has invalid cardinality (column 'cardinality')",
                )
            )
            row_ok = False
        else:
            if not src_code and card != "0:1":
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="CROSSWALK_CODE_EMPTY",
                        severity=SEVERITY_ERROR,
                        concept_id=cid,
                        path=csv_rel,
                        message=f"row {row_num} has empty source_code for cardinality {card}",
                    )
                )
                row_ok = False
            if not tgt_code and card != "1:0":
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="CROSSWALK_CODE_EMPTY",
                        severity=SEVERITY_ERROR,
                        concept_id=cid,
                        path=csv_rel,
                        message=f"row {row_num} has empty target_code for cardinality {card}",
                    )
                )
                row_ok = False

        start_dt: datetime | None = None
        end_dt: datetime | None = None
        if not vf_raw:
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_INTERVAL_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=cid,
                    path=csv_rel,
                    message=f"row {row_num} missing valid_from timestamp",
                )
            )
            row_ok = False
        else:
            try:
                start_dt = parse_timestamp(vf_raw)
            except ValueError:
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="CROSSWALK_INTERVAL_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=cid,
                        path=csv_rel,
                        message=f"row {row_num} has unparseable valid_from timestamp",
                    )
                )
                row_ok = False

        if vt_raw:
            try:
                end_dt = parse_timestamp(vt_raw)
            except ValueError:
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="CROSSWALK_INTERVAL_INVALID",
                        severity=SEVERITY_ERROR,
                        concept_id=cid,
                        path=csv_rel,
                        message=f"row {row_num} has unparseable valid_to timestamp",
                    )
                )
                row_ok = False

        if start_dt is not None and end_dt is not None and start_dt >= end_dt:
            findings.append(
                Finding(
                    code="ODKN-E013",
                    subcode="CROSSWALK_INTERVAL_INVALID",
                    severity=SEVERITY_ERROR,
                    concept_id=cid,
                    path=csv_rel,
                    message=f"row {row_num} has valid_from >= valid_to",
                )
            )
            row_ok = False

        weight_val: Decimal | None = None
        has_weight = False
        weight_valid = True
        if has_weight_col:
            w_raw = (row.get("weight") or "").strip()
            if w_raw:
                has_weight = True
                try:
                    w_dec = Decimal(w_raw)
                except InvalidOperation:
                    weight_valid = False
                else:
                    if not w_dec.is_finite() or w_dec <= Decimal("0") or w_dec > Decimal("1"):
                        weight_valid = False
                    else:
                        weight_val = w_dec
                if not weight_valid:
                    findings.append(
                        Finding(
                            code="ODKN-E013",
                            subcode="CROSSWALK_WEIGHT_INVALID",
                            severity=SEVERITY_ERROR,
                            concept_id=cid,
                            path=csv_rel,
                            message=f"row {row_num} has invalid weight (must be finite Decimal in (0, 1])",
                        )
                    )

        if has_rule_ref_col:
            rr_raw = (row.get("rule_ref") or "").strip()
            if rr_raw and rr_raw not in checked_rule_refs:
                checked_rule_refs.add(rr_raw)
                if rr_raw.startswith(("http://", "https://", "file:", "ftp:")) or ".." in rr_raw.split("/"):
                    findings.append(
                        Finding(
                            code="ODKN-E013",
                            subcode="CROSSWALK_RULE_REF_INVALID",
                            severity=SEVERITY_ERROR,
                            concept_id=cid,
                            path=csv_rel,
                            message=f"row {row_num} rule_ref must be a bundle-confined .md path",
                        )
                    )
                else:
                    rr_rel = resolve_bundle_path(concept.rel_path, rr_raw)
                    if not rr_rel or not rr_rel.endswith(".md") or not bundle.exists(rr_rel):
                        findings.append(
                            Finding(
                                code="ODKN-E013",
                                subcode="CROSSWALK_RULE_REF_INVALID",
                                severity=SEVERITY_ERROR,
                                concept_id=cid,
                                path=csv_rel,
                                message=f"row {row_num} rule_ref target does not exist or is not a .md file",
                            )
                        )
                    else:
                        rr_text = bundle.read_bytes(rr_rel).decode("utf-8", errors="replace")
                        if scan_ipi(rr_text):
                            findings.append(
                                Finding(
                                    code="ODKN-E013",
                                    subcode="CROSSWALK_RULE_REF_INVALID",
                                    severity=SEVERITY_ERROR,
                                    concept_id=cid,
                                    path=rr_rel,
                                    message=f"row {row_num} rule_ref target contains IPI",
                                )
                            )

        if row_ok and start_dt is not None:
            ir = _IntervalRow(
                row_num=row_num,
                source_code=src_code,
                target_code=tgt_code,
                start=start_dt,
                end=end_dt,
                cardinality=card,
                weight=weight_val,
                has_weight=has_weight,
                weight_valid=weight_valid,
            )
            pair_groups.setdefault((src_code, tgt_code), []).append(ir)
            if src_code:
                src_groups.setdefault(src_code, []).append(ir)

    # 1. Non-overlap per (source_code, target_code) pair
    for idx_num, ((_s, _t), rows) in enumerate(sorted(pair_groups.items()), start=1):
        if len(rows) > 1:
            findings.extend(
                _check_non_overlap(
                    rows,
                    concept_id=cid,
                    csv_rel=csv_rel,
                    label=f"(source_code, target_code) pair #{idx_num}",
                )
            )

    # 2. Non-overlap for 1:1 / 1:0 rows on same source_code (including against 1:N / M:N)
    #    and O(N log N) sweep-line weight conservation on 1:N / M:N
    for src_idx, (_src, rows) in enumerate(sorted(src_groups.items()), start=1):
        label = f"source_code group #{src_idx}"
        exclusive_rows = [r for r in rows if r.cardinality in ("1:1", "1:0")]
        if exclusive_rows:
            # Check exclusive rows against all rows for this source_code (except themselves)
            ordered_all = sorted(rows, key=lambda r: (r.start, r.row_num))
            for i, cur in enumerate(ordered_all):
                if cur.cardinality not in ("1:1", "1:0"):
                    continue
                for j in range(i + 1, len(ordered_all)):
                    nxt = ordered_all[j]
                    if cur.end is not None and nxt.start >= cur.end:
                        break
                    if _intervals_overlap(cur.start, cur.end, nxt.start, nxt.end):
                        findings.append(
                            Finding(
                                code="ODKN-E013",
                                subcode="CROSSWALK_OVERLAP",
                                severity=SEVERITY_ERROR,
                                concept_id=cid,
                                path=csv_rel,
                                message=(
                                    f"conflicting {cur.cardinality} overlap for {label} "
                                    f"(rows {cur.row_num} and {nxt.row_num})"
                                ),
                            )
                        )
        findings.extend(_sweep_line_weights(rows, concept_id=cid, csv_rel=csv_rel, source_label=label))

    return sort_findings(findings)


def validate_crosswalks_and_variables(
    bundle: BundleFS,
    *,
    registry: ContractAdapterRegistry | None = None,
    max_rows: int = DEFAULT_CROSSWALK_MAX_ROWS,
    max_bytes: int = DEFAULT_CROSSWALK_MAX_BYTES,
) -> list[Finding]:
    """Validate all Crosswalk CSVs and local Variable contract bindings in a bundle."""
    reg = registry or default_contract_registry()
    concepts = walk_concepts(bundle)
    findings: list[Finding] = []
    contract_cache: dict[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] = {}
    parse_errors_cache: dict[str, str] = {}

    for c in concepts:
        ctype = str(c.doc.frontmatter.get("type") or "").strip().lower()
        if ctype == "crosswalk":
            for dist_path in iter_local_csv_distributions(c):
                csv_rel = resolve_bundle_path(c.rel_path, dist_path)
                if not csv_rel:
                    findings.append(
                        Finding(
                            code="ODKN-E013",
                            subcode="CROSSWALK_FILE_MISSING",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=c.rel_path,
                            message=f"crosswalk distribution path {dist_path!r} escapes bundle root",
                        )
                    )
                    continue
                findings.extend(
                    validate_crosswalk_csv(
                        bundle, c, csv_rel, max_rows=max_rows, max_bytes=max_bytes
                    )
                )
        elif ctype == "variable":
            res_val = c.doc.frontmatter.get("resource")
            if not isinstance(res_val, str) or not res_val.strip():
                continue
            raw_res = res_val.strip()
            if raw_res.startswith(("http://", "https://")):
                continue
            if "#" not in raw_res:
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="VARIABLE_FRAGMENT_MISSING",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=c.rel_path,
                        message="Variable local resource must include #<fragment> pointer",
                    )
                )
                continue
            contract_part, fragment = raw_res.split("#", 1)
            contract_rel = resolve_bundle_path(c.rel_path, contract_part)
            if not contract_rel or not bundle.exists(contract_rel):
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="VARIABLE_COLUMN_NOT_FOUND",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=c.rel_path,
                        message=f"Variable contract {contract_part!r} not found in bundle",
                    )
                )
                continue

            if contract_rel in parse_errors_cache:
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="CONTRACT_PARSE_ERROR",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=contract_rel,
                        message=parse_errors_cache[contract_rel],
                    )
                )
                continue

            if contract_rel in contract_cache:
                adapter, fields = contract_cache[contract_rel]
            else:
                try:
                    raw_bytes = bundle.read_bytes(contract_rel)
                    parsed = parse_contract_bytes(raw_bytes, contract_rel)
                    adapter = reg.resolve("", contract_rel, parsed)
                    fields = (
                        adapter.extract_fields(contract_rel, parsed, bundle, diagnostics=findings)
                        if adapter is not None
                        else []
                    )
                    contract_cache[contract_rel] = (adapter, fields)
                except ContractParseError as exc:
                    parse_errors_cache[contract_rel] = str(exc)
                    findings.append(
                        Finding(
                            code="ODKN-E013",
                            subcode="CONTRACT_PARSE_ERROR",
                            severity=SEVERITY_ERROR,
                            concept_id=c.concept_id,
                            path=contract_rel,
                            message=str(exc),
                        )
                    )
                    continue

            if adapter is None or adapter.resolve_fragment(fragment, fields) is None:
                findings.append(
                    Finding(
                        code="ODKN-E013",
                        subcode="VARIABLE_COLUMN_NOT_FOUND",
                        severity=SEVERITY_ERROR,
                        concept_id=c.concept_id,
                        path=c.rel_path,
                        message=f"Variable fragment #{fragment} not found in contract {contract_rel!r}",
                    )
                )

    return sort_findings(findings)
