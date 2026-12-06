"""Property Suite 1: Crosswalk O(N log N) sweep-line vs. brute-force oracle & permutation invariance."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal

from hypothesis import given
from hypothesis import strategies as st

from odkn.domain.crosswalk_rules import (
    WEIGHT_TOLERANCE,
    IntervalRow,
    check_non_overlap,
    intervals_overlap,
    sweep_line_weights,
)

_BASE_EPOCH = datetime(2020, 1, 1, tzinfo=UTC)


@st.composite
def _interval_rows_strategy(draw: st.DrawFn) -> list[IntervalRow]:
    n = draw(st.integers(min_value=1, max_value=14))
    rows: list[IntervalRow] = []
    for idx in range(n):
        start_day = draw(st.integers(min_value=0, max_value=30))
        open_ended = draw(st.booleans())
        if open_ended:
            end_dt = None
        else:
            dur = draw(st.integers(min_value=1, max_value=15))
            end_dt = _BASE_EPOCH + timedelta(days=start_day + dur)
        start_dt = _BASE_EPOCH + timedelta(days=start_day)
        card = draw(st.sampled_from(["1:1", "1:N", "N:1", "M:N"]))
        has_w = draw(st.booleans())
        if has_w:
            w_tenths = draw(st.integers(min_value=1, max_value=10))
            w_val: Decimal | None = Decimal(w_tenths) / Decimal(10)
        else:
            w_val = None
        tgt = draw(st.sampled_from(["T1", "T2", "T3"]))
        rows.append(
            IntervalRow(
                row_num=idx + 2,
                source_code="S1",
                target_code=tgt,
                start=start_dt,
                end=end_dt,
                cardinality=card,
                weight=w_val,
                has_weight=has_w,
                weight_valid=True,
            )
        )
    return rows


def _brute_force_has_overlap(rows: list[IntervalRow]) -> bool:
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            if intervals_overlap(rows[i].start, rows[i].end, rows[j].start, rows[j].end):
                return True
    return False


def _brute_force_weight_subcodes(rows: list[IntervalRow]) -> set[str]:
    """Compute exact expected weight diagnostic subcodes via brute-force midpoint probing."""
    split_rows = [r for r in rows if r.cardinality in ("1:N", "M:N")]
    if not split_rows:
        return set()

    days: set[int] = set()
    for r in split_rows:
        days.add((r.start - _BASE_EPOCH).days)
        if r.end is not None:
            days.add((r.end - _BASE_EPOCH).days)
    pts = sorted(days)
    probe_times: list[datetime] = []
    for k in range(len(pts) - 1):
        mid_hours = (pts[k] + pts[k + 1]) * 12
        probe_times.append(_BASE_EPOCH + timedelta(hours=mid_hours))
    if any(r.end is None for r in split_rows) and pts:
        probe_times.append(_BASE_EPOCH + timedelta(days=pts[-1] + 1))

    subcodes: set[str] = set()
    for t in probe_times:
        active = [r for r in split_rows if r.start <= t and (r.end is None or t < r.end)]
        if not active:
            continue
        with_w = [r for r in active if r.has_weight]
        without_w = [r for r in active if not r.has_weight]
        if with_w and without_w:
            subcodes.add("CROSSWALK_WEIGHT_PARTIAL")
            continue
        if not with_w:
            subcodes.add("CROSSWALK_WEIGHT_MISSING")
            continue
        if any(not r.weight_valid or r.weight is None for r in with_w):
            continue
        total = sum((r.weight for r in with_w if r.weight is not None), Decimal("0"))
        if abs(total - Decimal("1")) > WEIGHT_TOLERANCE:
            subcodes.add("CROSSWALK_WEIGHT_SUM_INVALID")
    return subcodes


@given(rows=_interval_rows_strategy(), perm_seed=st.permutations(range(14)))
def test_sweep_line_matches_brute_force_oracle_and_is_permutation_invariant(
    rows: list[IntervalRow],
    perm_seed: list[int],
) -> None:
    # 1. Non-overlap check vs. O(N^2) pairwise oracle
    overlap_findings = check_non_overlap(rows, concept_id="cw/demo", csv_rel="cw.csv", label="pair #1")
    assert bool(overlap_findings) is _brute_force_has_overlap(rows)

    # 2. Sweep-line weight conservation vs. brute-force midpoint oracle
    sweep_findings = sweep_line_weights(rows, concept_id="cw/demo", csv_rel="cw.csv", source_label="src #1")
    got_subcodes = {f.subcode for f in sweep_findings}
    assert got_subcodes == _brute_force_weight_subcodes(rows)

    # 3. Row-order permutation invariance on diagnostic subcodes
    indices = [idx for idx in perm_seed if idx < len(rows)]
    permuted = [rows[idx] for idx in indices]
    perm_findings = sweep_line_weights(permuted, concept_id="cw/demo", csv_rel="cw.csv", source_label="src #1")
    assert {f.subcode for f in perm_findings} == got_subcodes
