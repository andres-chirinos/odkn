"""Port-injected Crosswalk CSV and Variable contract-binding validation workflows."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from decimal import Decimal, InvalidOperation

from ..domain.crosswalk_rules import (
    DEFAULT_CROSSWALK_MAX_BYTES,
    DEFAULT_CROSSWALK_MAX_ROWS,
    REQUIRED_CROSSWALK_COLUMNS,
    VALID_CARDINALITIES,
    IntervalRow,
    check_non_overlap,
    intervals_overlap,
    is_formula_cell,
    iter_local_csv_distributions,
    sweep_line_weights,
)
from ..domain.models import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    BundleSizeLimitError,
    ConceptEntry,
    ContractField,
    ContractParseError,
    Finding,
    sort_findings,
)
from ..domain.okf_rules import (
    CONTROL_PLANE_MAX_BYTES,
    is_concept_frontmatter,
    is_reserved_nav_path,
    resolve_bundle_path,
)
from ..domain.ports import (
    ContractAdapterRegistry,
    ContractParserFn,
    ContractSchemaAdapter,
    FrontmatterParserFn,
    ReadableBundlePort,
)
from ..domain.schema_markdown import CONTRACT_MAX_BYTES
from ..domain.security import scan_ipi
from ..domain.value_objects import Timestamp


def iter_local_csv_distributions_workflow(concept: ConceptEntry) -> list[str]:
    return iter_local_csv_distributions(concept)


def validate_crosswalk_csv_workflow(
    bundle: ReadableBundlePort,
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

    try:
        raw = bundle.read_bytes(csv_rel, max_bytes=max_bytes)
    except BundleSizeLimitError as exc:
        return [
            Finding(
                code="ODKN-E013",
                subcode="CROSSWALK_CAP_EXCEEDED",
                severity=SEVERITY_ERROR,
                concept_id=cid,
                path=csv_rel,
                message=f"crosswalk CSV exceeds byte cap ({max_bytes} bytes): {exc}",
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

    pair_groups: dict[tuple[str, str], list[IntervalRow]] = {}
    src_groups: dict[str, list[IntervalRow]] = {}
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
            if is_formula_cell(cell_val):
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
                start_dt = Timestamp.parse(vf_raw, allow_naive_utc=False).dt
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
                end_dt = Timestamp.parse(vt_raw, allow_naive_utc=False).dt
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
                    try:
                        rr_rel = resolve_bundle_path(concept.rel_path, rr_raw)
                    except ValueError:
                        rr_rel = ""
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
                        try:
                            rr_bytes = bundle.read_bytes(rr_rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
                        except BundleSizeLimitError:
                            findings.append(
                                Finding(
                                    code="ODKN-E013",
                                    subcode="CROSSWALK_RULE_REF_INVALID",
                                    severity=SEVERITY_ERROR,
                                    concept_id=cid,
                                    path=rr_rel,
                                    message=f"row {row_num} rule_ref target exceeds {CONTROL_PLANE_MAX_BYTES} bytes",
                                )
                            )
                        else:
                            if scan_ipi(rr_bytes.decode("utf-8", errors="replace")):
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
            ir = IntervalRow(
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

    for idx_num, ((_s, _t), rows) in enumerate(sorted(pair_groups.items()), start=1):
        if len(rows) > 1:
            findings.extend(
                check_non_overlap(
                    rows,
                    concept_id=cid,
                    csv_rel=csv_rel,
                    label=f"(source_code, target_code) pair #{idx_num}",
                )
            )

    for src_idx, (_src, rows) in enumerate(sorted(src_groups.items()), start=1):
        label = f"source_code group #{src_idx}"
        exclusive_rows = [r for r in rows if r.cardinality in ("1:1", "1:0")]
        if exclusive_rows:
            ordered_all = sorted(rows, key=lambda r: (r.start, r.row_num))
            for i, cur in enumerate(ordered_all):
                if cur.cardinality not in ("1:1", "1:0"):
                    continue
                for j in range(i + 1, len(ordered_all)):
                    nxt = ordered_all[j]
                    if cur.end is not None and nxt.start >= cur.end:
                        break
                    if intervals_overlap(cur.start, cur.end, nxt.start, nxt.end):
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
        findings.extend(sweep_line_weights(rows, concept_id=cid, csv_rel=csv_rel, source_label=label))

    return sort_findings(findings)


def validate_crosswalks_workflow(
    bundle: ReadableBundlePort,
    *,
    parse_document_fn: FrontmatterParserFn,
    parse_contract_fn: ContractParserFn,
    registry: ContractAdapterRegistry,
    max_rows: int = DEFAULT_CROSSWALK_MAX_ROWS,
    max_bytes: int = DEFAULT_CROSSWALK_MAX_BYTES,
) -> list[Finding]:
    """Validate all Crosswalk CSVs and local Variable contract bindings in a bundle."""
    concepts: list[ConceptEntry] = []
    for rel in bundle.list_files():
        if not rel.endswith(".md"):
            continue
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts) or is_reserved_nav_path(rel):
            continue
        try:
            raw_md = bundle.read_bytes(rel, max_bytes=CONTROL_PLANE_MAX_BYTES)
            doc = parse_document_fn(raw_md)
        except Exception:
            continue
        if is_concept_frontmatter(doc.frontmatter):
            concepts.append(ConceptEntry(concept_id=rel[:-3], rel_path=rel, raw=raw_md, doc=doc))
    concepts.sort(key=lambda e: e.concept_id)

    findings: list[Finding] = []
    contract_cache: dict[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] = {}
    parse_errors_cache: dict[str, str] = {}

    for c in concepts:
        ctype = str(c.doc.frontmatter.get("type") or "").strip().lower()
        if ctype == "crosswalk":
            for dist_path in iter_local_csv_distributions(c):
                try:
                    csv_rel = resolve_bundle_path(c.rel_path, dist_path)
                except ValueError:
                    csv_rel = ""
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
                    validate_crosswalk_csv_workflow(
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
            try:
                contract_rel = resolve_bundle_path(c.rel_path, contract_part)
            except ValueError:
                contract_rel = ""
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
                    try:
                        raw_bytes = bundle.read_bytes(contract_rel, max_bytes=CONTRACT_MAX_BYTES)
                    except BundleSizeLimitError as exc:
                        raise ContractParseError(str(exc)) from exc
                    parsed = parse_contract_fn(raw_bytes, contract_rel)
                    adapter = registry.resolve("", contract_rel, parsed)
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
