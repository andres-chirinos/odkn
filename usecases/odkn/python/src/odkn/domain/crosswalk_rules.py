"""Pure Crosswalk temporal interval overlap, sweep-line weight conservation, and CSV cell rules."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any

from .models import SEVERITY_ERROR, SEVERITY_WARNING, ConceptEntry, Finding

REQUIRED_CROSSWALK_COLUMNS = ("source_code", "target_code", "valid_from", "valid_to", "cardinality")
VALID_CARDINALITIES = frozenset({"1:1", "1:N", "N:1", "M:N", "1:0", "0:1"})
WEIGHT_TOLERANCE = Decimal("1e-6")
DEFAULT_CROSSWALK_MAX_ROWS = 200_000
DEFAULT_CROSSWALK_MAX_BYTES = 10 << 20

_PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$")
_FORMULA_PREFIXES = ("=", "+", "@", "\t", "\r")


@dataclass(frozen=True)
class IntervalRow:
    row_num: int
    source_code: str
    target_code: str
    start: datetime
    end: datetime | None
    cardinality: str
    weight: Decimal | None
    has_weight: bool
    weight_valid: bool


def is_csv_distribution(dist: dict[str, Any]) -> bool:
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
        if isinstance(d, dict) and is_csv_distribution(d):
            out.append(str(d["path"]).strip())
    return out


def is_formula_cell(val: str) -> bool:
    """Return True if a CSV cell starts with a spreadsheet formula injection prefix."""
    if not val:
        return False
    if val.startswith(_FORMULA_PREFIXES):
        return True
    if val.startswith("-"):
        return _PURE_NEGATIVE_NUMBER_RE.match(val) is None
    return False


def intervals_overlap(a_start: datetime, a_end: datetime | None, b_start: datetime, b_end: datetime | None) -> bool:
    """Return True when half-open intervals [a_start, a_end) and [b_start, b_end) intersect."""
    if a_end is not None and a_end <= b_start:
        return False
    if b_end is not None and b_end <= a_start:
        return False
    return True


def check_non_overlap(
    rows: Sequence[IntervalRow],
    *,
    concept_id: str,
    csv_rel: str,
    label: str,
) -> list[Finding]:
    """Verify sorted half-open intervals do not overlap for a given group key."""
    findings: list[Finding] = []
    ordered = sorted(rows, key=lambda r: (r.start, r.row_num))
    for idx in range(len(ordered) - 1):
        cur = ordered[idx]
        nxt = ordered[idx + 1]
        if intervals_overlap(cur.start, cur.end, nxt.start, nxt.end):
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


def sweep_line_weights(
    src_rows: Sequence[IntervalRow],
    *,
    concept_id: str,
    csv_rel: str,
    source_label: str,
) -> list[Finding]:
    """O(N log N) Decimal sweep-line weight conservation check on 1:N / M:N active sub-intervals."""
    findings: list[Finding] = []
    split_rows = [r for r in src_rows if r.cardinality in ("1:N", "M:N")]
    if not split_rows:
        return findings

    boundaries = sorted({r.start for r in split_rows} | {r.end for r in split_rows if r.end is not None})
    has_unbounded = any(r.end is None for r in split_rows)

    segments: list[tuple[datetime, datetime | None]] = []
    for i in range(len(boundaries) - 1):
        if boundaries[i] < boundaries[i + 1]:
            segments.append((boundaries[i], boundaries[i + 1]))
    if has_unbounded and boundaries:
        segments.append((boundaries[-1], None))

    ordered = sorted(split_rows, key=lambda r: r.start)
    cursor = 0
    active: list[IntervalRow] = []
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
