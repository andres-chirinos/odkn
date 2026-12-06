"""Property Suite 3: Path confinement, RFC 3339 Timestamp round-trips, & YAML 1.2 Core Schema."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from odkn.adapters.yaml_parser import (
    YAML11_DIVERGENT_BOOL_KEYS,
    parse_contract_bytes,
    parse_document,
)
from odkn.domain.okf_rules import resolve_bundle_path
from odkn.domain.value_objects import Timestamp

_SAFE_SEGMENT = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
    min_size=1,
    max_size=10,
).filter(lambda s: s not in (".", ".."))


@given(
    base_segs=st.lists(_SAFE_SEGMENT, min_size=1, max_size=4),
    ref_segs=st.lists(st.sampled_from(["..", ".", "a", "b", "sub", "file.csv"]), min_size=1, max_size=5),
    leading_slash=st.booleans(),
)
def test_resolve_bundle_path_confinement_and_idempotence(
    base_segs: list[str],
    ref_segs: list[str],
    leading_slash: bool,
) -> None:
    base_rel = "/".join(base_segs) + ".md"
    raw_ref = ("/" if leading_slash else "") + "/".join(ref_segs)
    try:
        resolved = resolve_bundle_path(base_rel, raw_ref)
    except ValueError:
        return

    assert not resolved.startswith("/")
    assert ".." not in resolved.split("/")
    assert "." not in resolved.split("/")
    # Fixed-point idempotence from bundle root
    assert resolve_bundle_path("index.md", resolved) == resolved
    assert resolve_bundle_path(base_rel, "/" + resolved) == resolved


@given(
    dt=st.datetimes(
        min_value=datetime(1970, 1, 1),
        max_value=datetime(2100, 12, 31),
    ),
    offset_minutes=st.integers(min_value=-720, max_value=840),
)
def test_timestamp_rfc3339_roundtrip_and_strict_naive_rejection(
    dt: datetime,
    offset_minutes: int,
) -> None:
    # Naive datetime is strictly rejected unless allow_naive_utc=True
    with pytest.raises(ValueError):
        Timestamp.parse(dt, allow_naive_utc=False)

    tz = timezone(timedelta(minutes=offset_minutes))
    aware = dt.replace(tzinfo=tz)
    ts = Timestamp.parse(aware.isoformat())
    rendered = ts.to_rfc3339()
    assert rendered.endswith("Z")
    reparsed = Timestamp.parse(rendered)
    assert reparsed == ts
    assert reparsed.dt == aware.astimezone(UTC)


@given(
    y11_key=st.sampled_from(sorted(YAML11_DIVERGENT_BOOL_KEYS)),
    sexagesimal=st.sampled_from(["1:1", "1:0", "0:1", "12:30:00"]),
    leading_zero=st.sampled_from(["010", "007", "01234"]),
    octal_val=st.integers(min_value=0, max_value=511),
    hex_val=st.integers(min_value=0, max_value=4095),
    core_bool=st.sampled_from(["true", "True", "TRUE", "false", "False", "FALSE"]),
)
def test_yaml12_core_schema_scalar_types_and_w007_ambiguous_key_detection(
    y11_key: str,
    sexagesimal: str,
    leading_zero: str,
    octal_val: int,
    hex_val: int,
    core_bool: str,
) -> None:
    md = (
        "---\n"
        f"{y11_key}: {sexagesimal}\n"
        f"code: {leading_zero}\n"
        f"oct_num: 0o{octal_val:o}\n"
        f"hex_num: 0x{hex_val:x}\n"
        f"flag: {core_bool}\n"
        f"yaml11_val: {y11_key}\n"
        "iso_date: 2026-06-30\n"
        "---\nBody\n"
    ).encode()

    doc = parse_document(md)
    fm = doc.frontmatter
    # Sexagesimals, leading-zero codes, YAML 1.1 bool tokens, and ISO dates remain strings!
    assert fm[y11_key] == sexagesimal and isinstance(fm[y11_key], str)
    assert fm["code"] == leading_zero and isinstance(fm["code"], str)
    assert fm["yaml11_val"] == y11_key and isinstance(fm["yaml11_val"], str)
    assert fm["iso_date"] == "2026-06-30" and isinstance(fm["iso_date"], str)
    # YAML 1.2 Core ints & bools resolve accurately
    assert fm["oct_num"] == octal_val and type(fm["oct_num"]) is int
    assert fm["hex_num"] == hex_val and type(fm["hex_num"]) is int
    assert fm["flag"] is (core_bool.lower() == "true")
    # Unquoted YAML 1.1 divergent key triggers ambiguous_yaml11_keys (ODKN-W007)
    assert len(doc.ambiguous_yaml11_keys) == 1

    # Quoted key must NOT trigger ambiguous_yaml11_keys
    quoted_doc = parse_document(f'---\n"{y11_key}": 1\n---\n'.encode())
    assert quoted_doc.ambiguous_yaml11_keys == []

    # Contract YAML parser shares identical Core Schema semantics
    contract_parsed = parse_contract_bytes(f"cardinality: {sexagesimal}\ncode: {leading_zero}\n".encode(), "c.yaml")
    assert contract_parsed == {"cardinality": sexagesimal, "code": leading_zero}
