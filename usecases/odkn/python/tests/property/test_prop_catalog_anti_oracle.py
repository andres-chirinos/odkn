"""Pure-domain Hypothesis property tests for static catalog packing, CSV escaping, and Markdown scrubbing."""

from __future__ import annotations

import csv
import io
import json

from hypothesis import given
from hypothesis import strategies as st

from odkn.domain.catalog_rules import (
    CATALOG_NODES_SCHEMA,
    derive_access_rights,
    pack_items_by_size,
    scrub_or_check_markdown_links,
    serialize_csv_rows,
)


@given(
    items=st.dictionaries(
        keys=st.from_regex(r"b:[a-z][a-z0-9_]{1,8}", fullmatch=True),
        values=st.fixed_dictionaries({"payload": st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 ", max_size=60)}),
        min_size=1,
        max_size=15,
    ),
    target_bytes=st.integers(min_value=140, max_value=500),
)
def test_prop_pack_items_by_size_complete_deterministic_and_bounded(
    items: dict[str, dict[str, str]],
    target_bytes: int,
) -> None:
    max_bytes = max(target_bytes, 2048)
    packs_a, map_a = pack_items_by_size(items, "demo", "docs", target_bytes=target_bytes, max_bytes=max_bytes)
    packs_b, map_b = pack_items_by_size(items, "demo", "docs", target_bytes=target_bytes, max_bytes=max_bytes)

    assert packs_a == packs_b
    assert map_a == map_b
    assert set(map_a.keys()) == set(items.keys())

    seen_keys: list[str] = []
    for rel_path, raw, meta in packs_a:
        assert len(raw) <= max_bytes
        assert meta["path"] == rel_path
        assert meta["bytes"] == len(raw)
        parsed = json.loads(raw.decode("utf-8"))
        assert parsed["pack_kind"] == "docs"
        assert parsed["bundle_slug"] == "demo"
        assert meta["count"] == len(parsed["items"])
        for k in parsed["items"]:
            assert map_a[k] == rel_path
            seen_keys.append(k)
    assert sorted(seen_keys) == sorted(items.keys())


@given(
    west=st.floats(min_value=-180.0, max_value=-0.01, allow_nan=False, allow_infinity=False),
    south=st.floats(min_value=-90.0, max_value=-0.01, allow_nan=False, allow_infinity=False),
    formula_prefix=st.sampled_from(["=", "+", "@", "\t", "-cmd|"]),
    suffix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12),
)
def test_prop_serialize_csv_preserves_negative_floats_and_neutralizes_utf8_formulas(
    west: float,
    south: float,
    formula_prefix: str,
    suffix: str,
) -> None:
    title = f"{formula_prefix}{suffix}"
    row = {
        "node_key": "b:c",
        "bundle_slug": "b",
        "concept_id": "c",
        "rel_path": "c.md",
        "title": title,
        "summary": "s",
        "okf_type": "Dataset",
        "odkn_category": "data",
        "status": "active",
        "effective_tlp": "TLP:CLEAR",
        "access_rights": "PUBLIC",
        "access_tier_hint": None,
        "access_kinds_pipe": "",
        "auth_schemes_pipe": "",
        "has_odrl_policy": False,
        "allow_external_llm_context": True,
        "trust_tier": "unverified",
        "crypto_tier": "unsigned",
        "crypto_verified": False,
        "origin_verified": False,
        "primary_signer_role": None,
        "primary_signer_subject": None,
        "is_stale": False,
        "drift_status": "unknown",
        "primary_media_type": None,
        "temporal_start": None,
        "temporal_end": None,
        "periodicity": None,
        "bbox_west": west,
        "bbox_south": south,
        "bbox_east": None,
        "bbox_north": None,
        "tags_pipe": "",
        "doc_pack": "packs/docs-b-000.json",
        "preview_pack": None,
    }
    raw_csv = serialize_csv_rows([row], CATALOG_NODES_SCHEMA).decode("utf-8")
    assert "\r\n" not in raw_csv
    parsed_rows = list(csv.DictReader(io.StringIO(raw_csv)))
    assert len(parsed_rows) == 1
    out = parsed_rows[0]
    assert out["title"] == "'" + title
    assert not out["bbox_west"].startswith("'")
    assert not out["bbox_south"].startswith("'")
    assert float(out["bbox_west"]) == west
    assert float(out["bbox_south"]) == south


@given(
    code_line=st.text(alphabet="abcdefghijklmnopqrstuvwxyz[]()./_- ", min_size=1, max_size=40),
    label=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 ", min_size=1, max_size=20),
)
def test_prop_scrub_markdown_preserves_fences_and_is_idempotent(code_line: str, label: str) -> None:
    body = (
        f"See [{label}](omitted.md) and [ok](admitted.md).\n\n"
        f"```markdown\n[secret](secret.md) {code_line}\n```\n"
    )
    once, links_once = scrub_or_check_markdown_links(
        body,
        "index_doc.md",
        admitted_md_paths={"admitted.md"},
        tlp_omitted_paths={"secret.md"},
        trust_omitted_paths={"omitted.md"},
    )
    twice, links_twice = scrub_or_check_markdown_links(
        once,
        "index_doc.md",
        admitted_md_paths={"admitted.md"},
        tlp_omitted_paths={"secret.md"},
        trust_omitted_paths={"omitted.md"},
    )
    assert once == twice
    assert links_once == links_twice == [("admitted.md", "ok")]
    assert f"[secret](secret.md) {code_line}" in once
    assert "(omitted.md)" not in once
    assert label in once


@given(
    tlp=st.sampled_from(["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT"]),
    tier=st.sampled_from([None, "", "L0", "L1", "L2", "L3"]),
)
def test_prop_derive_access_rights_always_returns_valid_eu_token(tlp: str, tier: str | None) -> None:
    token = derive_access_rights(tlp, tier)
    assert token in {"PUBLIC", "RESTRICTED", "NON_PUBLIC"}
    if tier in ("L2", "L3") or tlp in ("TLP:AMBER", "TLP:AMBER+STRICT"):
        assert token == "NON_PUBLIC"
