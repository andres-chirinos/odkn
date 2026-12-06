"""Property Suite 5: Progressive observed_profile shedding & MCP row/profile truncation invariants."""

from __future__ import annotations

import copy
import json

from hypothesis import given
from hypothesis import strategies as st

from odkn.domain.drift_rules import _shed_observed_profile, truncate_report_profiles
from odkn.domain.models import ContractField
from odkn.domain.schema_markdown import cap_schema_markdown_rows, render_schema_markdown


@given(
    num_checks=st.integers(min_value=0, max_value=12),
    num_gaps=st.integers(min_value=0, max_value=12),
    max_bytes=st.integers(min_value=160, max_value=1200),
)
def test_progressive_shedding_order_byte_cap_and_idempotence(
    num_checks: int,
    num_gaps: int,
    max_bytes: int,
) -> None:
    orig_checks = [
        {"rule_id": f"rule-{i:02d}", "status": "warn", "severity": "warning", "affected_count": i}
        for i in range(num_checks)
    ]
    orig_gaps = [[f"2025-01-{i + 1:02d}", f"2025-01-{i + 2:02d}"] for i in range(num_gaps)]
    prof: dict[str, object] = {"profiled_at": "2026-12-05T00:00:00Z", "row_count": 42}
    if orig_checks:
        prof["checks"] = orig_checks
    if orig_gaps:
        prof["gap_intervals"] = orig_gaps

    shed = _shed_observed_profile(prof, max_bytes=max_bytes)  # type: ignore[arg-type]
    encoded = json.dumps(shed, separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= max_bytes

    # Idempotence
    assert _shed_observed_profile(shed, max_bytes=max_bytes) == shed

    kept_checks = shed.get("checks", [])
    kept_gaps = shed.get("gap_intervals", [])
    # Strict priority: gap_intervals may only be shed after checks[] is completely empty!
    if len(kept_gaps) < len(orig_gaps):
        assert kept_checks == []
        assert shed.get("gaps_truncated") is True
    else:
        assert "gaps_truncated" not in shed


@given(
    num_fields=st.integers(min_value=1, max_value=25),
    max_bytes=st.integers(min_value=120, max_value=900),
)
def test_mcp_row_truncation_clean_newlines_and_profile_copy_immutability(
    num_fields: int,
    max_bytes: int,
) -> None:
    fields = [
        ContractField(
            contract_path="c.json",
            resource="res",
            field=f"col_{i:03d}_unicode_áéíóú",
            raw_type="string",
            required=True,
        )
        for i in range(num_fields)
    ]
    full_md = render_schema_markdown(fields, derived_notice=True)
    capped, was_trunc = cap_schema_markdown_rows(full_md, max_bytes=max_bytes)
    assert len(capped.encode("utf-8")) <= max_bytes
    if capped:
        assert capped.endswith("\n")
    assert full_md.startswith(capped)
    assert was_trunc is (capped != full_md)

    # Profile budget truncation never mutates original report dict
    rep = {
        "concept_id": "datasets/x",
        "observed_attestation": {
            "status": "ok",
            "distributions": [
                {"target_ref": f"d{i}", "observed_profile": {"profiled_at": "2026-12-05T00:00:00Z", "pad": "x" * 120}}
                for i in range(6)
            ],
        },
    }
    snap = copy.deepcopy(rep)
    out = truncate_report_profiles(rep, max_bytes=max_bytes)
    assert rep == snap
    used = sum(
        len(json.dumps(d["observed_profile"], separators=(",", ":")).encode("utf-8"))
        for d in out["observed_attestation"]["distributions"]  # type: ignore[index]
        if d["observed_profile"] is not None
    )
    assert used <= max_bytes
