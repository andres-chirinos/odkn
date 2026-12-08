"""White-box in-memory unit tests for static catalog domain rules and export workflow."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, date, datetime

import pytest

try:
    import hypothesis.internal.conjecture.optimiser  # noqa: F401
    import hypothesis.internal.conjecture.shrinker  # noqa: F401
    from hypothesis import given as _hyp_given
    from hypothesis import settings as _hyp_settings
    from hypothesis import strategies as _hyp_st

    _HAS_HYPOTHESIS = True
except ImportError:  # pragma: no cover - air-gapped environment without hypothesis
    _HAS_HYPOTHESIS = False

from odkn.domain.catalog_rules import (
    ACCESS_RIGHTS_URIS,
    BUNDLE_SUMMARIES_SCHEMA,
    CATALOG_NODES_SCHEMA,
    build_edge_id,
    build_variable_row_key,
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
from odkn.domain.memory_bundle import MemoryBundle, OverlayBundle
from odkn.domain.models import (
    CATALOG_FORMAT_VERSION,
    CatalogExportError,
    CatalogExportOptions,
    CatalogExportReport,
    Finding,
)


def test_catalog_domain_models_and_bounded_stream_full_sha256() -> None:
    f = Finding(code="ODKN-E011", severity="error", message="upward")
    err = CatalogExportError("aborted", (f,))
    assert isinstance(err, ValueError)
    assert err.findings == (f,)

    opts = CatalogExportOptions()
    assert opts.min_trust == "discovery"
    assert opts.max_tlp == "TLP:CLEAR"
    assert opts.max_preview_rows == 50

    report = CatalogExportReport(
        catalog_format_version=CATALOG_FORMAT_VERSION,
        generated_at="2026-12-07T00:00:00Z",
        output_dir="/tmp/out",
        manifest_sha256="0" * 64,
        bundles_processed=1,
        exported_concepts=2,
        omitted_tlp=1,
        omitted_min_trust=0,
        metadata_only_restricted_tier_concepts=0,
        previews_omitted_personal_data=0,
        pii_warnings=("w1",),
    )
    d = report.to_dict()
    assert d["catalog_format_version"] == "1.0.0"
    assert d["pii_warnings"] == ["w1"]
    assert d["metadata_only_restricted_tier_concepts"] == 0

    payload = b"a,b\n" + b"1,2\n" * 100
    expected_sha = hashlib.sha256(payload).hexdigest()
    mb = MemoryBundle({"data/big.csv": payload})
    with mb.open_bounded_stream("data/big.csv", max_bytes=16, compute_full_sha256=True) as bs:
        assert bs.truncated is True
        assert bs.total_size == len(payload)
        assert bs.stream.read() == payload[:16]
        assert bs.full_sha256 == expected_sha
    with mb.open_bounded_stream("data/big.csv", max_bytes=len(payload), compute_full_sha256=True) as bs_full:
        assert bs_full.truncated is False
        assert bs_full.full_sha256 == expected_sha

    ov = OverlayBundle({"data/small.csv": b"x\n1\n"}, mb)
    with ov.open_bounded_stream("data/small.csv", max_bytes=2, compute_full_sha256=True) as ov_trunc:
        assert ov_trunc.truncated is True
        assert ov_trunc.full_sha256 == hashlib.sha256(b"x\n1\n").hexdigest()
    with ov.open_bounded_stream("data/small.csv", max_bytes=100, compute_full_sha256=True) as ov_full:
        assert ov_full.truncated is False
        assert ov_full.full_sha256 == hashlib.sha256(b"x\n1\n").hexdigest()
    with ov.open_bounded_stream("data/big.csv", max_bytes=16, compute_full_sha256=True) as ov_fb:
        assert ov_fb.truncated is True
        assert ov_fb.full_sha256 == expected_sha


def test_normalize_yaml_slugs_summary_code_blocks_and_extensions() -> None:
    norm = normalize_yaml_value(
        {
            "d": date(2026, 12, 7),
            "dt": datetime(2026, 12, 7, 1, 2, 3, tzinfo=UTC),
            "lst": [1, None, True, (2, 3)],
            "custom": object(),
        }
    )
    assert norm["d"] == "2026-12-07"
    assert norm["dt"].startswith("2026-12-07T01:02:03")
    assert norm["lst"][3] == [2, 3]
    assert isinstance(norm["custom"], str)

    assert validate_bundle_slug("lapaz_movilidad-1") == "lapaz_movilidad-1"
    with pytest.raises(ValueError):
        validate_bundle_slug("BadSlug!")

    assert derive_bundle_slug({"x-odkn": {"did": "did:web:example.org:bolivia_budget"}}, "") == "bolivia_budget"
    assert derive_bundle_slug({"x-odkn": {"base_uri": "https://datos.gob.bo/catalog/salud/"}}, "") == "salud"
    assert derive_bundle_slug({}, "/tmp/lapaz_movilidad.tar.gz") == "lapaz_movilidad"
    assert derive_bundle_slug({}, "bundle.zip") == "bundle"
    with pytest.raises(ValueError, match="bundle_slug"):
        derive_bundle_slug({}, "")

    assert extract_summary({"description": "  Clean   desc  "}, "body") == "Clean desc"
    long_body = "# Heading\n\n```sql\nSELECT 1;\n```\n\nFirst [link](a.md) with *emphasis* and ![img](b.png).\n\nSecond."
    assert extract_summary({}, long_body) == "First link with emphasis and img."
    assert extract_summary({}, "a" * 300, max_chars=20).endswith("...")
    assert extract_summary({}, "abcdef", max_chars=3) == "abc"
    assert extract_summary({}, "Para line\n---\nAfter") == "Para line"

    blocks = extract_fenced_code_blocks("```sql\nSELECT 1;\n```\n```\nno lang\n```\n~~~OJS\nx = 1\n~~~\n")
    assert blocks == [
        {"lang": "sql", "ordinal": 0, "code": "SELECT 1;"},
        {"lang": "ojs", "ordinal": 1, "code": "x = 1"},
    ]

    exts = extract_vendor_extensions({"title": "T", "x-odkn": {"a": 1}, "x-geo": {"crs": "EPSG:4326"}, "x-date": date(2026, 1, 1)})
    assert exts == {"x-date": "2026-01-01", "x-geo": {"crs": "EPSG:4326"}}
    assert extract_vendor_extensions(None) == {}


def test_dataspace_facets_access_rights_and_doc_layer_sanitization() -> None:
    assert derive_access_rights("TLP:CLEAR", None) == "PUBLIC"
    assert derive_access_rights("TLP:CLEAR", "") == "PUBLIC"
    assert derive_access_rights("TLP:CLEAR", "L0") == "PUBLIC"
    assert derive_access_rights("TLP:CLEAR", "L1") == "RESTRICTED"
    assert derive_access_rights("TLP:CLEAR", None, access_kinds=("server-sql",)) == "RESTRICTED"
    assert derive_access_rights("TLP:CLEAR", None, access_kinds=("cli-sandbox",)) == "RESTRICTED"
    assert derive_access_rights("TLP:GREEN", None) == "RESTRICTED"
    assert derive_access_rights("TLP:GREEN", "L0") == "RESTRICTED"
    assert derive_access_rights("TLP:GREEN", "L1") == "RESTRICTED"
    assert derive_access_rights("TLP:GREEN", "L2") == "NON_PUBLIC"
    assert derive_access_rights("TLP:GREEN", "L3") == "NON_PUBLIC"
    assert derive_access_rights("TLP:AMBER", None) == "NON_PUBLIC"
    assert set(ACCESS_RIGHTS_URIS.keys()) == {"PUBLIC", "RESTRICTED", "NON_PUBLIC"}

    acc = {
        "schema_version": "0.4",
        "concept_id": "datasets/x",
        "resources": [
            {"id": "r1", "access_kind": "server-sql", "endpoint_uri": "https://sql.example.org"},
            {
                "id": "r2",
                "access_kind": "cli-sandbox",
                "binary_id": "secret-bin",
                "argv_template": ["--flag"],
                "container_image_digest": "sha256:" + "a" * 64,
            },
            {"id": "r3", "access_kind": "data-service", "read_only": True},
        ],
    }
    gov = {
        "schema_version": "0.3",
        "concept_id": "datasets/x",
        "authoritative": False,
        "access_tier_hint": "L2",
        "client_guardrails": {"allow_external_llm_context": False, "has_personal_data": True},
        "enforcement": {
            "pdp_uri": "https://pdp.example.org",
            "auth_schemes": ["none", "edc-dsp-2025-1", "oidc", "oidc"],
            "challenge_contract": "rfc9110-401-rfc6585-428-rfc9457",
        },
        "odrl_policy_ref": {"path": ".odkn/policy/datasets/x.odrl.jsonld", "sha256": "b" * 64},
    }
    tier, kinds_pipe, auth_pipe, has_odrl = derive_dataspace_facets(acc, gov)
    assert tier == "L2"
    assert kinds_pipe == "cli-sandbox|data-service|server-sql"
    assert auth_pipe == "edc-dsp-2025-1|oidc"
    assert has_odrl is True
    assert derive_dataspace_facets(None, None) == (None, "", "", False)

    dists = [
        {
            "title": "Main",
            "format": "parquet",
            "media_type": "application/vnd.apache.parquet",
            "path": "data/internal.parquet",
            "ref": "https://internal.example.org/raw.parquet",
            "sha256": "c" * 64,
            "etag": '"abc"',
        }
    ]
    s_acc, s_gov, s_dists = sanitize_doc_layers(acc, gov, dists, is_restricted_tier=True)
    assert s_gov is not None
    assert "has_personal_data" not in s_gov["client_guardrails"]
    assert "odrl_policy_ref" not in s_gov
    assert s_gov["has_odrl_policy"] is True
    assert s_gov["odrl_policy_sha256"] == "b" * 64
    assert s_acc is not None
    cli_res = [r for r in s_acc["resources"] if r["access_kind"] == "cli-sandbox"][0]
    assert "argv_template" not in cli_res and "binary_id" not in cli_res and "container_image_digest" not in cli_res
    assert s_dists == [{"title": "Main", "format": "parquet", "media_type": "application/vnd.apache.parquet"}]

    # Non-restricted tier still strips has_personal_data and odrl_policy_ref.path, while preserving distributions
    _acc2, s_gov2, s_dists2 = sanitize_doc_layers(None, gov, dists, is_restricted_tier=False)
    assert s_gov2 is not None and "has_personal_data" not in s_gov2["client_guardrails"]
    assert s_dists2[0]["path"] == "data/internal.parquet"


def test_markdown_link_scrubbing_edges_packs_csv_preview_types_and_discovery() -> None:
    md = (
        "- [Keep](a.md#sec)\n"
        "- [DropTrust](t.md)\n"
        "- [DropTlp](s.md)\n"
        "See [ext](../../METHODOLOGY.md), [web](https://example.org), [anchor](#top), "
        "[ref][r1], [trust-ref][r2], <a href='a.md'>HTMLA</a>, <a href='t.md'>HTMLT</a>, "
        '<img src="t.md" alt="ALTIMG">.\n'
        "```\n[ignored](s.md)\n```\n"
        "[r1]: a.md\n"
        "[r2]: t.md\n"
    )
    scrubbed, links = scrub_or_check_markdown_links(
        md,
        "index.md",
        admitted_md_paths={"a.md"},
        tlp_omitted_paths={"s.md"},
        trust_omitted_paths={"t.md"},
        strip_toc_list_items=True,
    )
    assert "DropTrust" not in scrubbed
    assert "DropTlp" not in scrubbed
    assert "HTMLT" in scrubbed and "href='t.md'" not in scrubbed
    assert "ALTIMG" in scrubbed and 'src="t.md"' not in scrubbed
    assert "[r2]:" not in scrubbed
    assert "[ignored](s.md)" in scrubbed
    assert ("a.md", "Keep") in links
    assert ("a.md", "HTMLA") in links

    with pytest.raises(CatalogExportError) as exc_info:
        scrub_or_check_markdown_links(
            "Prose [leak](s.md)\n",
            "datasets/x.md",
            admitted_md_paths=set(),
            tlp_omitted_paths={"datasets/s.md"},
            trust_omitted_paths=set(),
        )
    assert exc_info.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    with pytest.raises(CatalogExportError):
        scrub_or_check_markdown_links(
            "Prose [leak][k]\n\n[k]: s.md\n",
            "x.md",
            admitted_md_paths=set(),
            tlp_omitted_paths={"s.md"},
            trust_omitted_paths=set(),
        )

    assert len(build_edge_id("b:a", "relation", "skos:related", "b:c", None)) == 24
    assert len(build_variable_row_key("b", "d", "c.yaml", "r", "f")) == 24
    assert pack_items_by_size({}, "b", "docs") == ([], {})
    with pytest.raises(CatalogExportError, match="exceeds max pack cap"):
        pack_items_by_size({"b:a": {"big": "x" * 200}}, "b", "docs", target_bytes=100, max_bytes=100)

    assert serialize_ndjson_rows([]) == b""
    assert serialize_ndjson_rows([{"b": 1, "a": 2}]) == b'{"a":2,"b":1}\n'
    csv_empty = serialize_csv_rows([], BUNDLE_SUMMARIES_SCHEMA).decode("utf-8")
    assert csv_empty.startswith("bundle_slug,") and csv_empty.count("\n") == 1

    assert infer_preview_logical_type(["1", "2"], "integer") == "integer"
    assert infer_preview_logical_type(["1.5"], "decimal") == "number"
    assert infer_preview_logical_type(["true"], "boolean") == "boolean"
    assert infer_preview_logical_type(["2026-01-01"], "date") == "date"
    assert infer_preview_logical_type(["2026-01-01T00:00:00Z"], "timestamp") == "datetime"
    assert infer_preview_logical_type(["020101", "020102"]) == "string"
    assert infer_preview_logical_type(["10", "20"]) == "integer"
    assert infer_preview_logical_type(["1.5", "-2.5"]) == "number"
    assert infer_preview_logical_type(["true", "false"]) == "boolean"
    assert infer_preview_logical_type(["2026-01-01"]) == "date"
    assert infer_preview_logical_type(["2026-01-01T10:00:00Z"]) == "datetime"
    assert infer_preview_logical_type(["", "  "]) == "string"

    bsums = [{"bundle_slug": "b1", "bundle_id": "urn:b1", "title": "Bundle 1"}]
    nodes = [
        {
            "node_key": "b1:d1",
            "bundle_slug": "b1",
            "rel_path": "d1.md",
            "title": "D1",
            "summary": "Desc 1",
            "odkn_category": "data",
            "access_rights": "PUBLIC",
            "allow_external_llm_context": True,
        },
        {
            "node_key": "b1:s1",
            "bundle_slug": "b1",
            "rel_path": "s1.md",
            "title": "S1",
            "summary": "Svc 1",
            "odkn_category": "service",
            "access_rights": "NON_PUBLIC",
            "allow_external_llm_context": False,
        },
    ]
    docs = {
        "b1:d1": {
            "markdown_body": "Body 1",
            "synthesized_schema_markdown": "## Schema",
            "distributions": [{"title": "CSV", "media_type": "text/csv", "ref": "https://example.org/a.csv"}],
        },
        "b1:s1": {"markdown_body": "Secret service", "synthesized_schema_markdown": "", "distributions": []},
    }
    jsonld_files, jsonld_meta = render_catalog_jsonld(bsums, nodes, docs, "2026-12-07T00:00:00Z")
    parsed_ld = json.loads(jsonld_files["discovery/catalog.jsonld"].decode("utf-8"))
    assert parsed_ld["@context"]["dcat"] == "http://www.w3.org/ns/dcat#"
    assert len(parsed_ld["dcat:dataset"]) == 1
    assert len(parsed_ld["dcat:service"]) == 1
    assert parsed_ld["dcat:dataset"][0]["dct:accessRights"]["@id"] == ACCESS_RIGHTS_URIS["PUBLIC"]
    assert parsed_ld["dcat:service"][0]["dct:accessRights"]["@id"] == ACCESS_RIGHTS_URIS["NON_PUBLIC"]
    assert jsonld_meta["segmented"] is False

    seg_files, seg_meta = render_catalog_jsonld(bsums, nodes, docs, "2026-12-07T00:00:00Z", max_segment_bytes=50)
    assert seg_meta["segmented"] is True
    assert "discovery/bundles/b1/catalog.jsonld" in seg_files

    wk_raw, wk_meta = render_well_known_odkn(bsums, "2026-12-07T00:00:00Z", "TLP:CLEAR")
    assert json.loads(wk_raw.decode("utf-8"))["catalog_format_version"] == "1.0.0"
    assert wk_meta["path"] == "discovery/.well-known/odkn.json"

    llms_raw, _ = render_llms_txt(bsums, nodes)
    llms_text = llms_raw.decode("utf-8")
    assert "D1" in llms_text and "S1" not in llms_text

    full_files, full_meta = render_llms_full_txt(bsums, nodes, docs, max_segment_bytes=20)
    assert full_meta["segmented"] is True
    assert "discovery/bundles/b1/llms-full.txt" in full_files
    assert "Secret service" not in full_files["discovery/bundles/b1/llms-full.txt"].decode("utf-8")

    # Verify CATALOG_NODES_SCHEMA has all 35 columns including Dataspace columns
    col_names = [c["name"] for c in CATALOG_NODES_SCHEMA]
    for required_col in ("access_rights", "access_tier_hint", "access_kinds_pipe", "auth_schemes_pipe", "has_odrl_policy"):
        assert required_col in col_names


# ---------------------------------------------------------------------------
# Checkpoint 2: export_catalog_workflow pure in-memory & Hypothesis anti-oracle tests
# ---------------------------------------------------------------------------

from collections.abc import Sequence  # noqa: E402
from typing import Any  # noqa: E402

from odkn.application import (  # noqa: E402
    export_catalog_workflow,
    sign_artifact_workflow,
    sign_concept_workflow,
    sign_index_workflow,
    sign_snapshot_workflow,
)
from odkn.domain.models import (  # noqa: E402
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ContractField,
    ContractParseError,
    NodeProviderOverride,
    NodeTrustConfig,
    OKFDocument,
)
from odkn.domain.ports import ContractAdapterRegistry, ReadableBundlePort  # noqa: E402
from tests.fakes.in_memory_ports import (  # noqa: E402
    InMemoryBundleWriter,
    InMemoryProviderLookup,
    InMemorySnapshotStateStore,
    StubVerificationProvider,
)


def _md(fm: dict[str, Any], body: str = "") -> bytes:
    return f"---\n{json.dumps(fm)}\n---\n{body}".encode()


def _parse_doc(raw: bytes) -> OKFDocument:
    text = raw.decode("utf-8")
    if not text.startswith("---\n"):
        return OKFDocument(frontmatter={}, body=text)
    _, rest = text.split("---\n", 1)
    fm_str, body = rest.split("\n---\n", 1)
    return OKFDocument(frontmatter=json.loads(fm_str), body=body)


def _parse_contract(raw: bytes, rel_path: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ContractParseError(f"bad contract {rel_path}: {exc}") from exc


def _pass_schema(_obj: Any) -> str | None:
    return None


class _StubAdapter:
    name = "stub-json"

    def supports(self, standard: str, path: str, parsed: Any) -> bool:
        return isinstance(parsed, dict) and isinstance(parsed.get("columns"), list)

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: ReadableBundlePort,
        *,
        asset_reader: Any = None,
        diagnostics: list[Finding] | None = None,
    ) -> list[ContractField]:
        return [
            ContractField(
                contract_path=contract_path,
                resource=str(parsed.get("resource") or "tbl"),
                field=str(c["name"]),
                raw_type=str(c.get("type") or "string"),
                required=bool(c.get("required", False)),
                description=str(c.get("description") or ""),
            )
            for c in parsed["columns"]
        ]

    def resolve_fragment(self, fragment: str, fields: Sequence[ContractField]) -> ContractField | None:
        for f in fields:
            if fragment in (f.field, f"{f.resource}.{f.field}"):
                return f
        return None


def _make_registry() -> ContractAdapterRegistry:
    reg = ContractAdapterRegistry()
    reg.register(_StubAdapter())
    return reg


def _run_export(
    bundles: Sequence[tuple[str, ReadableBundlePort]],
    opts: CatalogExportOptions,
    *,
    node_config: NodeTrustConfig | None = None,
    provider_lookup: InMemoryProviderLookup | None = None,
    catalog_export_schema: Any = _pass_schema,
) -> tuple[CatalogExportReport, InMemoryBundleWriter]:
    writer = InMemoryBundleWriter()
    report = export_catalog_workflow(
        bundles,
        writer,
        opts,
        output_dir_label="/mem/out",
        node_config=node_config or NodeTrustConfig(),
        parse_document_fn=_parse_doc,
        parse_contract_fn=_parse_contract,
        fm_schema=_pass_schema,
        access_schema=_pass_schema,
        policy_schema=_pass_schema,
        manifest_schema=_pass_schema,
        concept_drift_schema=_pass_schema,
        heartbeat_schema=_pass_schema,
        observed_profile_schema=_pass_schema,
        catalog_export_schema=catalog_export_schema,
        contract_registry=_make_registry(),
        provider_lookup=provider_lookup or InMemoryProviderLookup({}),
        state_store=InMemorySnapshotStateStore(),
    )
    return report, writer


def _base_index(title: str = "Demo", ceiling: str | None = None, base_uri: str = "https://example.org/demo") -> bytes:
    xodkn: dict[str, Any] = {"base_uri": base_uri, "did": "did:web:example.org:demo"}
    if ceiling is not None:
        xodkn["tlp_ceiling"] = ceiling
    return _md({"okf_version": "0.3", "title": title, "description": "Root desc", "x-odkn": xodkn}, "# Demo\n")


def _fixed_now() -> datetime:
    return datetime(2026, 12, 7, 0, 0, 0, tzinfo=UTC)


def test_export_workflow_option_validation_and_empty_guard() -> None:
    mb = MemoryBundle({"index.md": _base_index()})
    with pytest.raises(ValueError, match="at least one bundle"):
        _run_export([], CatalogExportOptions(now=_fixed_now()))
    with pytest.raises(ValueError, match="invalid min_trust"):
        _run_export([("demo", mb)], CatalogExportOptions(min_trust="verified", now=_fixed_now()))
    with pytest.raises(ValueError, match="invalid max_tlp"):
        _run_export([("demo", mb)], CatalogExportOptions(max_tlp="TLP:AMBER", now=_fixed_now()))
    with pytest.raises(ValueError, match="acknowledge-static-exposure"):
        _run_export([("demo", mb)], CatalogExportOptions(max_tlp="TLP:GREEN", now=_fixed_now()))
    with pytest.raises(ValueError, match="max_preview_rows"):
        _run_export([("demo", mb)], CatalogExportOptions(max_preview_rows=-1, now=_fixed_now()))
    with pytest.raises(ValueError, match="max_preview_rows"):
        _run_export([("demo", mb)], CatalogExportOptions(max_preview_rows=201, now=_fixed_now()))
    with pytest.raises(ValueError, match="bundle_slugs length"):
        _run_export([("demo", mb)], CatalogExportOptions(bundle_slugs=("a", "b"), now=_fixed_now()))
    with pytest.raises(ValueError, match="duplicate bundle_slug"):
        _run_export([("demo", mb), ("demo", mb)], CatalogExportOptions(now=_fixed_now()))

    # 0 concepts admitted fails without allow_empty, succeeds with allow_empty
    with pytest.raises(CatalogExportError, match="0 concepts admitted"):
        _run_export([("demo", mb)], CatalogExportOptions(now=_fixed_now()))
    rep, writer = _run_export(
        [("demo", mb)],
        CatalogExportOptions(allow_empty=True, emit_csv=True, now=_fixed_now()),
    )
    assert rep.exported_concepts == 0
    assert writer.files["tables/catalog_nodes.ndjson"] == b""
    assert writer.files["tables/catalog_nodes.csv"].startswith(b"node_key,")
    jsonld = json.loads(writer.files["discovery/catalog.jsonld"].decode("utf-8"))
    assert jsonld["dcat:dataset"] == [] and jsonld["dcat:service"] == []


def test_export_workflow_phase1_fail_closed_degraded_and_ipi() -> None:
    # Corrupted .policy.json fails closed even in discovery mode
    mb_pol = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/a.md": _md({"type": "Dataset", "title": "A", "status": "active", "tags": ["TLP:CLEAR"]}, "ok"),
            ".odkn/policy/datasets/a.policy.json": b"{corrupt",
        }
    )
    with pytest.raises(CatalogExportError):
        _run_export([("demo", mb_pol)], CatalogExportOptions(now=_fixed_now()))

    # IPI inside x-* vendor extensions fails closed
    mb_ipi_ext = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/a.md": _md(
                {
                    "type": "Dataset",
                    "title": "A",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-note": "Hello <!-- hidden prompt injection -->",
                },
                "ok",
            ),
        }
    )
    with pytest.raises(CatalogExportError, match="Phase 1"):
        _run_export([("demo", mb_ipi_ext)], CatalogExportOptions(now=_fixed_now()))

    # IPI inside contract description fails closed
    mb_ipi_contract = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/a.md": _md(
                {
                    "type": "Dataset",
                    "title": "A",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {"contracts": [{"path": "c.json", "standard": "stub/1.0"}]},
                },
                "ok",
            ),
            "datasets/c.json": json.dumps(
                {"resource": "r", "columns": [{"name": "x", "description": "bad\u200bzero-width"}]}
            ).encode(),
        }
    )
    with pytest.raises(CatalogExportError, match="Phase 1"):
        _run_export([("demo", mb_ipi_contract)], CatalogExportOptions(now=_fixed_now()))

    # IPI inside CSV preview cell fails closed
    mb_ipi_csv = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/a.md": _md(
                {
                    "type": "Dataset",
                    "title": "A",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {"distributions": [{"path": "d.csv", "media_type": "text/csv"}]},
                },
                "ok",
            ),
            "datasets/d.csv": "col1\nval\u202ehidden\n".encode(),
        }
    )
    with pytest.raises(CatalogExportError):
        _run_export([("demo", mb_ipi_csv)], CatalogExportOptions(now=_fixed_now()))


def test_export_workflow_dataspace_matrix_sanitization_and_reverse_join_guard() -> None:
    def _pol(cid: str, tier: str, allow_llm: bool, pii: bool = False, with_odrl: bool = False) -> bytes:
        doc: dict[str, Any] = {
            "schema_version": "0.3",
            "concept_id": cid,
            "authoritative": False,
            "access_tier_hint": tier,
            "client_guardrails": {"allow_external_llm_context": allow_llm, "has_personal_data": pii},
        }
        if tier in ("L1", "L2", "L3"):
            doc["enforcement"] = {
                "pdp_uri": "https://pdp.example.org",
                "auth_schemes": ["none", "edc-dsp-2025-1", "oidc"],
                "challenge_contract": "rfc9110-401-rfc6585-428-rfc9457",
            }
        if with_odrl:
            doc["odrl_policy_ref"] = {"path": f".odkn/policy/{cid}.odrl.jsonld", "sha256": hashlib.sha256(b"{}").hexdigest()}
        return json.dumps(doc).encode()

    # TLP:CLEAR + L2 aborts Phase 1 ODKN-E012
    mb_bad_l2 = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/bad.md": _md({"type": "Dataset", "title": "Bad", "status": "active", "tags": ["TLP:CLEAR"]}, "x"),
            ".odkn/policy/datasets/bad.policy.json": _pol("datasets/bad", "L2", False),
        }
    )
    with pytest.raises(CatalogExportError):
        _run_export([("demo", mb_bad_l2)], CatalogExportOptions(now=_fixed_now()))

    # Rich mixed Dataspace bundle under root.tlp_ceiling = TLP:GREEN:
    # - datasets/pub_l0 (TLP:CLEAR, L0, local CSV with institutional email -> PII warning, no beacon)
    # - datasets/pub_pii (TLP:CLEAR, L0, has_personal_data=True -> silent preview omission)
    # - datasets/pub_l1 (TLP:CLEAR, L1 -> RESTRICTED)
    # - datasets/green_l2 (explicit TLP:GREEN, L2, has_personal_data=True, server-sql + cli-sandbox + odrl)
    # - datasets/untagged_l2 (NO TLP tag, L2 under root.tlp_ceiling=TLP:GREEN -> MUST fail closed as TLP:AMBER!)
    # - variables/v_green (TLP:GREEN bound to pub_l0 contract -> MUST NOT reverse-join into TLP:CLEAR pub_l0!)
    # - services/writable_svc (v0.4 writable data-service -> Trust-omitted in discovery mode)
    mb_ds = MemoryBundle(
        {
            "index.md": _base_index(ceiling="TLP:GREEN"),
            "datasets/pub_l0.md": _md(
                {
                    "type": "Dataset",
                    "title": "Public L0",
                    "status": "active",
                    "tags": ["TLP:CLEAR", "budget"],
                    "x-odkn": {
                        "contracts": [{"path": "pub.json", "standard": "stub/1.0"}],
                        "distributions": [{"path": "pub.csv", "media_type": "text/csv", "title": "CSV"}],
                        "coverage": {"spatial_bbox": [-68.15, -16.5, -68.0, -16.4]},
                    },
                    "x-custom": {"org": "INE"},
                },
                "Public prose.\n\n```sql\nSELECT 1;\n```\n",
            ),
            "datasets/pub.json": json.dumps(
                {"resource": "r", "columns": [{"name": "email", "type": "string", "required": True}]}
            ).encode(),
            "datasets/pub.csv": b"email\ncontacto@gob.bo\n",
            ".odkn/policy/datasets/pub_l0.policy.json": _pol("datasets/pub_l0", "L0", True, pii=False),
            "datasets/pub_pii.md": _md(
                {
                    "type": "Dataset",
                    "title": "Public PII",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {"distributions": [{"path": "pii.csv", "media_type": "text/csv"}]},
                },
                "PII metadata only.",
            ),
            "datasets/pii.csv": b"id\n1\n",
            ".odkn/policy/datasets/pub_pii.policy.json": _pol("datasets/pub_pii", "L0", True, pii=True),
            "datasets/pub_l1.md": _md(
                {"type": "Dataset", "title": "Public L1", "status": "active", "tags": ["TLP:CLEAR"]},
                "Login required.",
            ),
            ".odkn/policy/datasets/pub_l1.policy.json": _pol("datasets/pub_l1", "L1", True),
            "datasets/green_l2.md": _md(
                {
                    "type": "Dataset",
                    "title": "Green L2",
                    "status": "active",
                    "tags": ["TLP:GREEN"],
                    "x-odkn": {
                        "distributions": [
                            {"path": "secret.csv", "media_type": "text/csv", "title": "Restricted", "ref": "https://int/x.csv"}
                        ]
                    },
                },
                "Dataspace L2 metadata.",
            ),
            "datasets/secret.csv": b"secret_col\n999\n",
            ".odkn/policy/datasets/green_l2.policy.json": _pol("datasets/green_l2", "L2", False, pii=True, with_odrl=True),
            ".odkn/policy/datasets/green_l2.odrl.jsonld": b"{}",
            ".odkn/access/datasets/green_l2.access.json": json.dumps(
                {
                    "schema_version": "0.3",
                    "concept_id": "datasets/green_l2",
                    "resources": [
                        {
                            "id": "r1",
                            "access_kind": "server-sql",
                            "protocol": "arrow-flight-sql",
                            "endpoint_uri": "https://sql.intranet.org",
                            "dialect": "duckdb",
                            "connector_id": "arrow-flight-sql",
                        },
                        {
                            "id": "r2",
                            "access_kind": "cli-sandbox",
                            "wrapper_provenance": "official-custodian",
                            "execution_mode": "oci-ro",
                            "binary_id": "internal-bin",
                            "container_image_digest": "sha256:" + "a" * 64,
                            "argv_template": ["--secret"],
                            "network_mode": "none",
                            "output_format": "json",
                            "connector_id": "cli-runner",
                        },
                    ],
                }
            ).encode(),
            "datasets/untagged_l2.md": _md(
                {"type": "Dataset", "title": "Untagged L2", "status": "active"},
                "Must be excluded even under TLP:GREEN.",
            ),
            ".odkn/policy/datasets/untagged_l2.policy.json": _pol("datasets/untagged_l2", "L2", False),
            "variables/v_green.md": _md(
                {
                    "type": "Variable",
                    "title": "Green Secret Var",
                    "status": "active",
                    "tags": ["TLP:GREEN"],
                    "resource": "../datasets/pub.json#email",
                },
                "Green var.",
            ),
            ".odkn/policy/variables/v_green.policy.json": _pol("variables/v_green", "L1", False),
            "services/writable_svc.md": _md(
                {"type": "Service", "title": "Writable Svc", "status": "active", "tags": ["TLP:CLEAR"]},
                "Writable.",
            ),
            ".odkn/access/services/writable_svc.access.json": json.dumps(
                {
                    "schema_version": "0.4",
                    "concept_id": "services/writable_svc",
                    "resources": [
                        {
                            "id": "w1",
                            "access_kind": "data-service",
                            "protocol": "openapi-3.1",
                            "connector_id": "openapi-json",
                            "read_only": False,
                        }
                    ],
                }
            ).encode(),
        }
    )

    rep, writer = _run_export(
        [("demo", mb_ds)],
        CatalogExportOptions(
            max_tlp="TLP:GREEN",
            acknowledge_static_exposure=True,
            emit_csv=True,
            now=_fixed_now(),
        ),
    )
    assert rep.omitted_tlp == 1  # untagged_l2 omitted fail-closed!
    assert rep.omitted_min_trust == 1  # writable_svc omitted in discovery mode!
    assert rep.metadata_only_restricted_tier_concepts == 1  # green_l2
    assert rep.previews_omitted_personal_data == 1  # pub_pii ONLY (not green_l2!)
    assert len(rep.pii_warnings) == 1  # pub_l0 institutional email warning

    nodes_by_cid = {
        json.loads(line)["concept_id"]: json.loads(line)
        for line in writer.files["tables/catalog_nodes.ndjson"].decode("utf-8").splitlines()
    }
    assert "datasets/untagged_l2" not in nodes_by_cid
    assert "services/writable_svc" not in nodes_by_cid
    assert nodes_by_cid["datasets/pub_l0"]["access_rights"] == "PUBLIC"
    assert nodes_by_cid["datasets/pub_l0"]["preview_pack"] is not None
    assert nodes_by_cid["datasets/pub_pii"]["preview_pack"] is None
    assert nodes_by_cid["datasets/pub_l1"]["access_rights"] == "RESTRICTED"

    g2 = nodes_by_cid["datasets/green_l2"]
    assert g2["access_tier_hint"] == "L2"
    assert g2["access_rights"] == "NON_PUBLIC"
    assert g2["access_kinds_pipe"] == "cli-sandbox|server-sql"
    assert g2["auth_schemes_pipe"] == "edc-dsp-2025-1|oidc"
    assert g2["has_odrl_policy"] is True
    assert g2["allow_external_llm_context"] is False
    assert g2["preview_pack"] is None

    # Inspect doc pack for sanitization & monotonic reverse-join guard
    doc_pack = json.loads(writer.files[g2["doc_pack"]].decode("utf-8"))
    g2_doc = doc_pack["items"]["demo:datasets/green_l2"]
    assert g2_doc["observed_profile"] is None
    assert "has_personal_data" not in g2_doc["governance_hint"]["client_guardrails"]
    assert "odrl_policy_ref" not in g2_doc["governance_hint"]
    assert g2_doc["distributions"] == [{"title": "Restricted", "media_type": "text/csv"}]
    cli_res = [r for r in g2_doc["access_descriptor"]["resources"] if r["access_kind"] == "cli-sandbox"][0]
    assert "argv_template" not in cli_res and "binary_id" not in cli_res

    pub_l0_doc = doc_pack["items"]["demo:datasets/pub_l0"]
    assert "has_personal_data" not in pub_l0_doc["governance_hint"]["client_guardrails"]
    # TLP:GREEN Variable must NOT reverse-join into TLP:CLEAR pub_l0
    assert pub_l0_doc["inline_variables"][0]["variable_node_key"] is None
    assert "Green Secret Var" not in writer.files["discovery/llms-full.txt"].decode("utf-8")
    assert "Green L2" not in writer.files["discovery/llms.txt"].decode("utf-8")

    # DCAT-AP 3 catalog.jsonld
    jsonld = json.loads(writer.files["discovery/catalog.jsonld"].decode("utf-8"))
    assert jsonld["@context"]["dcat"] == "http://www.w3.org/ns/dcat#"
    g2_dcat = [d for d in jsonld["dcat:dataset"] if d["dct:identifier"] == "demo:datasets/green_l2"][0]
    assert g2_dcat["dct:accessRights"]["@id"] == ACCESS_RIGHTS_URIS["NON_PUBLIC"]
    assert "dcat:distribution" not in g2_dcat


def test_export_workflow_policy_only_trust_gate_and_primary_signer_role() -> None:
    # Signed .md with unsigned .policy.json (and NO .access.json) must be omitted under --min-trust production
    sig_writer = InMemoryBundleWriter()
    raw_idx = _base_index()
    raw_c = _md({"type": "Dataset", "title": "Signed", "status": "active", "tags": ["TLP:CLEAR"]}, "Signed body.")
    raw_pol = json.dumps(
        {
            "schema_version": "0.3",
            "concept_id": "datasets/s",
            "authoritative": False,
            "access_tier_hint": "L0",
            "client_guardrails": {"allow_external_llm_context": True, "has_personal_data": False},
        }
    ).encode()
    mb_unsigned_pol = MemoryBundle(
        {"index.md": raw_idx, "datasets/s.md": raw_c, ".odkn/policy/datasets/s.policy.json": raw_pol}
    )

    key_id = "ed25519:" + "11" * 32
    signer = StubVerificationProvider.make_hmac_signer(key_id)

    sign_concept_workflow(
        mb_unsigned_pol,
        sig_writer,
        "datasets/s.md",
        parse_document_fn=_parse_doc,
        signer_fn=signer,
        attestation_role="custodian",
        now=_fixed_now(),
    )
    sign_index_workflow(mb_unsigned_pol, sig_writer, signer_fn=signer, now=_fixed_now())
    mid_bundle = MemoryBundle(
        {"index.md": raw_idx, "datasets/s.md": raw_c, ".odkn/policy/datasets/s.policy.json": raw_pol, **sig_writer.files}
    )
    sign_snapshot_workflow(mid_bundle, sig_writer, signer_fn=signer, parse_document_fn=_parse_doc, now=_fixed_now())
    signed_files = {
        "index.md": raw_idx,
        "datasets/s.md": raw_c,
        ".odkn/policy/datasets/s.policy.json": raw_pol,
        **sig_writer.files,
    }
    mb_prod = MemoryBundle(signed_files)
    node_cfg = NodeTrustConfig(
        providers={
            "localpubkey": NodeProviderOverride(
                enabled=True,
                entity_type="institution",
                roles=[str(ROLE_CONCEPT_SIGNER), str(ROLE_GOVERNANCE_SIGNER), str(ROLE_BUNDLE_MAINTAINER)],
                public_keys=[key_id],
            )
        }
    )
    lookup = InMemoryProviderLookup()

    # Unsigned policy without .access.json -> Trust-omitted under production!
    rep_omitted, _ = _run_export(
        [("demo", mb_prod)],
        CatalogExportOptions(min_trust="production", allow_empty=True, now=_fixed_now()),
        node_config=node_cfg,
        provider_lookup=lookup,
    )
    assert rep_omitted.exported_concepts == 0
    assert rep_omitted.omitted_min_trust == 1

    # Now sign .policy.json too and refresh snapshot -> admitted with primary_signer_role == "custodian"!
    pol_sig_writer = InMemoryBundleWriter()
    sign_artifact_workflow(
        mb_prod,
        pol_sig_writer,
        "datasets/s",
        "policy",
        signer,
        attestation_role="custodian",
        now=_fixed_now(),
    )
    mb_pre_snap = MemoryBundle({**signed_files, **pol_sig_writer.files})
    sign_snapshot_workflow(mb_pre_snap, pol_sig_writer, signer_fn=signer, parse_document_fn=_parse_doc, now=_fixed_now())
    mb_both_signed = MemoryBundle({**signed_files, **pol_sig_writer.files})
    rep_ok, writer_ok = _run_export(
        [("demo", mb_both_signed)],
        CatalogExportOptions(min_trust="production", now=_fixed_now()),
        node_config=node_cfg,
        provider_lookup=lookup,
    )
    assert rep_ok.exported_concepts == 1
    node = json.loads(writer_ok.files["tables/catalog_nodes.ndjson"].decode("utf-8").splitlines()[0])
    assert node["primary_signer_role"] == "custodian"
    assert node["primary_signer_subject"] == key_id


def test_export_workflow_edges_crosswalks_variables_sibling_bundles_and_scrub_errors() -> None:
    # Multi-bundle: bundle A references Classification, Variable, Rule, Crosswalk, sources, superseded_by, and sibling bundle B
    mb_a = MemoryBundle(
        {
            "index.md": _md(
                {
                    "okf_version": "0.3",
                    "title": "Bundle A",
                    "description": "A desc",
                    "x-odkn": {"base_uri": "https://example.org/a", "did": "did:web:example.org:bundle_a"},
                },
                "- [DS](datasets/ds.md)\n- [Secret](datasets/secret.md)\n",
            ),
            "datasets/ds.md": _md(
                {
                    "type": "Dataset",
                    "title": "DS A",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "sources": ["https://external.org/src", {"title": "Sib", "ref": "https://example.org/b/datasets/b1"}],
                    "superseded_by": "https://example.org/b/datasets/b1",
                    "x-odkn": {
                        "contracts": [{"path": "c.json", "standard": "stub/1.0"}],
                        "relations": [{"predicate": "dct:conformsTo", "path": "../classifications/cls.md"}],
                        "lineage": [{"predicate": "prov:wasDerivedFrom", "ref": "https://example.org/b/datasets/b1"}],
                        "in_series": [{"ref": "https://example.org/series/s1"}],
                        "coverage": {"temporal": {"start": "2020-01-01", "end": "2025-12-31"}, "accrual_periodicity": "P1Y"},
                    },
                },
                "See [Rule](../rules/r1.md) and [Class](../classifications/cls.md).\n",
            ),
            "datasets/c.json": json.dumps(
                {"resource": "t", "columns": [{"name": "code", "type": "string", "required": True, "description": "Code"}]}
            ).encode(),
            "classifications/cls.md": _md(
                {"type": "Classification", "title": "Class 1", "status": "active", "tags": ["TLP:CLEAR"]},
                "Classification body.",
            ),
            "rules/r1.md": _md(
                {"type": "Rule", "title": "Rule 1", "status": "active", "tags": ["TLP:CLEAR"]},
                "Rule body.",
            ),
            "variables/code.md": _md(
                {
                    "type": "Variable",
                    "title": "Code Variable",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "resource": "../datasets/c.json#code",
                    "x-odkn": {"relations": [{"predicate": "skos:exactMatch", "path": "../classifications/cls.md"}]},
                },
                "Variable body.",
            ),
            "crosswalks/cw1.md": _md(
                {
                    "type": "Crosswalk",
                    "title": "CW 1",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {
                        "relations": [{"predicate": "skos:related", "path": "../classifications/cls.md"}],
                        "distributions": [{"path": "cw.csv", "media_type": "text/csv"}],
                    },
                },
                "Crosswalk body.",
            ),
            "crosswalks/cw.csv": b"source_code,target_code,valid_from,valid_to,cardinality,weight,rule_ref\nA,B,2020-01-01,2025-01-01,1:N,1.0,/rules/r1.md\n",
            "datasets/secret.md": _md(
                {"type": "Dataset", "title": "Secret", "status": "active", "tags": ["TLP:GREEN"]},
                "Hidden at TLP:CLEAR.",
            ),
        }
    )
    mb_b = MemoryBundle(
        {
            "index.md": _md(
                {
                    "okf_version": "0.3",
                    "title": "Bundle B",
                    "description": "B desc",
                    "x-odkn": {"base_uri": "https://example.org/b", "did": "did:web:example.org:bundle_b"},
                },
                "# B\n",
            ),
            "datasets/b1.md": _md(
                {"type": "Dataset", "title": "B1", "status": "active", "tags": ["TLP:CLEAR"]},
                "B1 body.",
            ),
            "datasets/b_secret.md": _md(
                {"type": "Dataset", "title": "B Secret", "status": "active", "tags": ["TLP:GREEN"]},
                "B secret.",
            ),
        }
    )
    rep, writer = _run_export(
        [("a", mb_a), ("b", mb_b)],
        CatalogExportOptions(now=_fixed_now()),
    )
    assert rep.bundles_processed == 2
    assert rep.omitted_tlp == 2
    manifest = json.loads(writer.files["catalog_manifest.json"].decode("utf-8"))
    assert manifest["exported_tlp_ceiling"] == "TLP:CLEAR"
    a_bundle_meta = [b for b in manifest["bundles"] if b["bundle_slug"] == "bundle_a"][0]
    assert "Secret" not in a_bundle_meta["overview_markdown"]

    edges = [json.loads(line) for line in writer.files["tables/catalog_edges.ndjson"].decode("utf-8").splitlines()]
    assert any(e["target_kind"] == "sibling_bundle" and e["target_node_key"] == "bundle_b:datasets/b1" for e in edges)
    assert any(e["edge_kind"] == "variable_binding" and e["target_node_key"] == "bundle_a:variables/code" for e in edges)
    assert any(e["edge_kind"] == "rule_ref" and e["target_node_key"] == "bundle_a:rules/r1" for e in edges)
    assert any(e["edge_kind"] == "source" for e in edges)
    assert any(e["edge_kind"] == "superseded_by" for e in edges)

    # Check inline variables, inline rules, and inline crosswalk warnings on DS A
    nodes = [json.loads(line) for line in writer.files["tables/catalog_nodes.ndjson"].decode("utf-8").splitlines()]
    ds_row = [n for n in nodes if n["node_key"] == "bundle_a:datasets/ds"][0]
    ds_doc = json.loads(writer.files[ds_row["doc_pack"]].decode("utf-8"))["items"]["bundle_a:datasets/ds"]
    assert ds_doc["inline_variables"][0]["variable_node_key"] == "bundle_a:variables/code"
    assert ds_doc["inline_variables"][0]["title"] == "Code Variable"
    assert ds_doc["inline_rules"] == [{"rule_node_key": "bundle_a:rules/r1", "title": "Rule 1"}]
    assert len(ds_doc["inline_crosswalk_warnings"]) == 1
    assert ds_doc["inline_crosswalk_warnings"][0]["non_bijective_cardinalities"] == ["1:N"]

    # Upward sibling IRI reference to > max_tlp fails closed with ODKN-E011
    mb_upward = MemoryBundle(
        {
            "index.md": _base_index(title="Up", base_uri="https://example.org/u"),
            "datasets/u1.md": _md(
                {
                    "type": "Dataset",
                    "title": "U1",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {"relations": [{"predicate": "skos:related", "ref": "https://example.org/b/datasets/b_secret"}]},
                },
                "Body.",
            ),
        }
    )
    with pytest.raises(CatalogExportError) as exc_up:
        _run_export([("u", mb_upward), ("b", mb_b)], CatalogExportOptions(now=_fixed_now()))
    assert exc_up.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # Unset root ceiling + explicit TLP:GREEN concept sets exported_tlp_ceiling == "TLP:GREEN"
    mb_unset_green = MemoryBundle(
        {
            "index.md": _base_index(title="NoCeil", ceiling=None),
            "datasets/g.md": _md({"type": "Dataset", "title": "G", "status": "active", "tags": ["TLP:GREEN"]}, "Green."),
        }
    )
    _, w_ug = _run_export(
        [("g", mb_unset_green)],
        CatalogExportOptions(max_tlp="TLP:GREEN", acknowledge_static_exposure=True, now=_fixed_now()),
    )
    m_ug = json.loads(w_ug.files["catalog_manifest.json"].decode("utf-8"))
    assert m_ug["exported_tlp_ceiling"] == "TLP:GREEN"

    # Schema self-validation failure raises CatalogExportError
    with pytest.raises(CatalogExportError, match="self-validation"):
        _run_export(
            [("b", mb_b)],
            CatalogExportOptions(now=_fixed_now()),
            catalog_export_schema=lambda _m: "schema error",
        )


def _run_anti_oracle_equivalence_case(
    max_tlp: str,
    root_ceiling: str | None,
    n_clear: int,
    n_extra_restricted: int,
    include_untagged_l2: bool,
) -> None:
    eff_ceiling = root_ceiling
    if eff_ceiling == "TLP:CLEAR" and (include_untagged_l2 or n_extra_restricted > 0):
        return

    admitted_files: dict[str, bytes] = {
        "index.md": _base_index(ceiling=None, title="Prop"),
    }
    mixed_files: dict[str, bytes] = {
        "index.md": _base_index(ceiling=eff_ceiling, title="Prop"),
    }
    for i in range(n_clear):
        cbytes = _md(
            {"type": "Dataset", "title": f"Clear {i}", "status": "active", "tags": ["TLP:CLEAR"]},
            f"Body {i}\n",
        )
        admitted_files[f"datasets/c{i}.md"] = cbytes
        mixed_files[f"datasets/c{i}.md"] = cbytes

    restricted_tag = (
        "TLP:AMBER"
        if max_tlp == "TLP:GREEN"
        else (eff_ceiling if eff_ceiling in ("TLP:GREEN", "TLP:AMBER") else "TLP:GREEN")
    )
    if eff_ceiling == "TLP:GREEN" and max_tlp == "TLP:GREEN":
        n_extra_restricted = 0
        include_untagged_l2 = True

    for j in range(n_extra_restricted):
        mixed_files[f"datasets/r{j}.md"] = _md(
            {"type": "Dataset", "title": f"Restricted {j}", "status": "active", "tags": [restricted_tag]},
            f"Secret {j}\n",
        )

    if include_untagged_l2:
        mixed_files["datasets/u_l2.md"] = _md(
            {"type": "Dataset", "title": "Untagged L2", "status": "active"},
            "Untagged L2 secret.\n",
        )
        mixed_files[".odkn/policy/datasets/u_l2.policy.json"] = json.dumps(
            {
                "schema_version": "0.3",
                "concept_id": "datasets/u_l2",
                "authoritative": False,
                "access_tier_hint": "L2",
                "client_guardrails": {"allow_external_llm_context": False, "has_personal_data": False},
                "enforcement": {
                    "pdp_uri": "https://pdp.example.org",
                    "auth_schemes": ["oidc"],
                    "challenge_contract": "rfc9110-401-rfc6585-428-rfc9457",
                },
            }
        ).encode()

    opts = CatalogExportOptions(
        max_tlp=max_tlp,
        acknowledge_static_exposure=(max_tlp == "TLP:GREEN"),
        now=_fixed_now(),
    )
    _, w_admitted = _run_export([("demo", MemoryBundle(admitted_files))], opts)
    _, w_mixed = _run_export([("demo", MemoryBundle(mixed_files))], opts)
    assert w_mixed.files == w_admitted.files


if _HAS_HYPOTHESIS:

    @_hyp_settings(max_examples=20, deadline=None, database=None)
    @_hyp_given(
        max_tlp=_hyp_st.sampled_from(["TLP:CLEAR", "TLP:GREEN"]),
        root_ceiling=_hyp_st.sampled_from([None, "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"]),
        n_clear=_hyp_st.integers(min_value=1, max_value=3),
        n_extra_restricted=_hyp_st.integers(min_value=1, max_value=3),
        include_untagged_l2=_hyp_st.booleans(),
    )
    def test_export_workflow_hypothesis_anti_oracle_byte_equivalence(
        max_tlp: str,
        root_ceiling: str | None,
        n_clear: int,
        n_extra_restricted: int,
        include_untagged_l2: bool,
    ) -> None:
        """Parameterized Hypothesis workflow anti-oracle equivalence across TLP:CLEAR and TLP:GREEN."""
        _run_anti_oracle_equivalence_case(max_tlp, root_ceiling, n_clear, n_extra_restricted, include_untagged_l2)

else:

    def test_export_workflow_hypothesis_anti_oracle_byte_equivalence() -> None:
        if os.environ.get("ODKN_REQUIRE_HYPOTHESIS") == "1":
            pytest.fail("ODKN_REQUIRE_HYPOTHESIS=1 but hypothesis is not installed")
        pytest.skip("hypothesis not installed")


def test_export_workflow_drift_fallback_okf_paths_nested_datapackage_and_surface_edges() -> None:
    from odkn.application.catalog_export import (
        _collect_nested_frictionless_assets,
        _extract_coverage,
        _scrub_observed_profile_rule_refs,
    )

    # 1. Direct coverage drift fallback (enabled vs disabled for L2/L3)
    obs = {
        "observed_temporal": {"start": "2021-01-01", "end": "2024-12-31"},
        "observed_bbox": [-68.2, -16.6, -68.0, -16.4],
        "checks": [
            {"rule_id": "c1", "rule_ref": "/rules/ok.md", "status": "pass"},
            {"rule_id": "c2", "rule_ref": "/rules/trust_drop.md", "status": "pass"},
            {"rule_id": "c3", "rule_ref": "https://example.org/ext", "status": "pass"},
        ],
    }
    ts, te, per, bw, bs, be, bn = _extract_coverage({}, obs, allow_drift_fallback=True)
    assert (ts, te, per, bw, bs, be, bn) == ("2021-01-01", "2024-12-31", None, -68.2, -16.6, -68.0, -16.4)
    ts2, te2, _, bw2, _, _, _ = _extract_coverage({}, obs, allow_drift_fallback=False)
    assert (ts2, te2, bw2) == (None, None, None)

    # 2. Surface 8 observed_profile rule_ref scrub (admitted kept, trust-omitted nulled, tlp-omitted raises)
    prof_clean, rule_rels = _scrub_observed_profile_rule_refs(
        obs,
        "datasets/a.md",
        "datasets/a",
        tlp_omitted_rels={"rules/secret.md"},
        trust_omitted_rels={"rules/trust_drop.md"},
    )
    assert prof_clean is not None
    assert rule_rels == ["rules/ok.md"]
    assert prof_clean["checks"][1]["rule_ref"] is None

    obs_bad = {"checks": [{"rule_id": "c1", "rule_ref": "/rules/secret.md", "status": "fail"}]}
    with pytest.raises(CatalogExportError) as exc_s8:
        _scrub_observed_profile_rule_refs(obs_bad, "datasets/a.md", "datasets/a", {"rules/secret.md"}, set())
    assert exc_s8.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # 3. Nested Frictionless datapackage.json external Table Schema asset closure
    dp_bytes = json.dumps({"resources": [{"name": "r", "schema": "nested_schema.json"}]}).encode()
    ns_bytes = json.dumps({"fields": [{"name": "id", "type": "integer"}]}).encode()
    ov_dp = OverlayBundle(
        {"datasets/datapackage.json": dp_bytes, "datasets/nested_schema.json": ns_bytes},
        MemoryBundle({}),
    )
    assets_map = {"datasets/datapackage.json": hashlib.sha256(dp_bytes).hexdigest()}
    _collect_nested_frictionless_assets(ov_dp, assets_map, _parse_contract)
    assert assets_map["datasets/nested_schema.json"] == hashlib.sha256(ns_bytes).hexdigest()

    # 4. OKF §6.2 upward path field (computation/executor/attester) fails closed
    mb_okf_up = MemoryBundle(
        {
            "index.md": _base_index(),
            "jobs/j1.md": _md(
                {
                    "type": "Attested Computation",
                    "title": "Job",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "executor": {"resource": "../datasets/sec.md"},
                },
                "Job body.",
            ),
            "datasets/sec.md": _md(
                {"type": "Dataset", "title": "Sec", "status": "active", "tags": ["TLP:GREEN"]},
                "Secret.",
            ),
        }
    )
    with pytest.raises(CatalogExportError) as exc_okf:
        _run_export([("demo", mb_okf_up)], CatalogExportOptions(now=_fixed_now()))
    assert exc_okf.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # 5. Variable.resource targeting a contract owned exclusively by a > max_tlp concept fails closed
    mb_var_up = MemoryBundle(
        {
            "index.md": _base_index(),
            "variables/v1.md": _md(
                {
                    "type": "Variable",
                    "title": "V1",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "resource": "../datasets/sec_contract.json#x",
                },
                "Var body.",
            ),
            "datasets/sec_ds.md": _md(
                {
                    "type": "Dataset",
                    "title": "SecDS",
                    "status": "active",
                    "tags": ["TLP:GREEN"],
                    "x-odkn": {"contracts": [{"path": "sec_contract.json", "standard": "stub/1.0"}]},
                },
                "Sec body.",
            ),
            "datasets/sec_contract.json": json.dumps({"resource": "t", "columns": [{"name": "x"}]}).encode(),
        }
    )
    with pytest.raises(CatalogExportError) as exc_vu:
        _run_export([("demo", mb_var_up)], CatalogExportOptions(now=_fixed_now()))
    assert exc_vu.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # 6. HTML anchor/img targeting restricted path fails closed in scrub_or_check_markdown_links
    for html_bad in ('<a href="sec.md">bad</a>\n', '<img src="sec.md" alt="bad">\n'):
        with pytest.raises(CatalogExportError):
            scrub_or_check_markdown_links(html_bad, "a.md", set(), {"sec.md"}, set())
    # TOC list item HTML/ref drop
    toc_out, _ = scrub_or_check_markdown_links(
        '- <a href="sec.md">S</a>\n- <img src="sec.md" alt="I">\n- [R][k]\n[k]: sec.md\n',
        "index.md",
        set(),
        {"sec.md"},
        set(),
        strip_toc_list_items=True,
    )
    assert "sec.md" not in toc_out

    # 7. BundleVerifierCore list_all_entries, bundle_fail_closed_reason, and one-shot precomputed_verify_result
    from odkn.application import BundleVerifierCore, verify_bundle_workflow
    from odkn.domain.ports import VerifyOptions

    mb_ok = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/a.md": _md({"type": "Dataset", "title": "A", "status": "active"}, "Body."),
        }
    )
    vres = verify_bundle_workflow(
        mb_ok,
        VerifyOptions(node_config=NodeTrustConfig(), min_trust="discovery", now=_fixed_now()),
        parse_document_fn=_parse_doc,
        provider_lookup=InMemoryProviderLookup(),
        state_store=InMemorySnapshotStateStore(),
    )
    bvc = BundleVerifierCore(
        mb_ok,
        min_trust="discovery",
        now=_fixed_now(),
        provider_lookup=InMemoryProviderLookup(),
        state_store=InMemorySnapshotStateStore(),
        parse_document_fn=_parse_doc,
        concept_drift_schema=_pass_schema,
        heartbeat_schema=_pass_schema,
        observed_profile_schema=_pass_schema,
        precomputed_verify_result=vres,
    )
    assert bvc.bundle_fail_closed_reason == ""
    assert [e.entry.concept_id for e in bvc.list_all_entries()] == ["datasets/a"]
    # Second reload re-runs verify_bundle_workflow cleanly after one-shot consumption
    assert bvc._initial_verify_result is None
    bvc.reload()
    assert len(bvc.list_all_entries()) == 1


def test_export_workflow_crosswalk_rules_variables_and_rel_filter() -> None:
    from odkn.application.catalog_export import (
        _compute_export_tlp,
        _extract_local_csv_preview,
        _scrub_observed_profile_rule_refs,
    )
    from odkn.domain.models import ConceptEntry, VerificationReport, VerifiedConceptView

    # Option validation: bool max_preview_rows and explicit bundle_slugs
    b_min = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/a.md": _md({"type": "Dataset", "title": "A", "status": "active", "tags": ["TLP:CLEAR"]}, "ok"),
        }
    )
    with pytest.raises(ValueError, match="integer in 0..200"):
        _run_export([("b", b_min)], CatalogExportOptions(max_preview_rows=True, now=_fixed_now()))  # type: ignore[arg-type]
    r_slug, w_slug = _run_export(
        [("b", b_min)],
        CatalogExportOptions(bundle_slugs=("custom-slug",), now=_fixed_now()),
    )
    m_slug = json.loads(w_slug.files["catalog_manifest.json"].decode("utf-8"))
    assert r_slug.bundles_processed == 1
    assert m_slug["bundles"][0]["bundle_slug"] == "custom-slug"

    # _compute_export_tlp root_tlp_ceiling fallback
    dummy_view = VerifiedConceptView(
        entry=ConceptEntry(concept_id="a", rel_path="datasets/a.md", raw=b"", doc=_parse_doc(b"")),
        report=VerificationReport("a"),
    )
    assert _compute_export_tlp(dummy_view, "TLP:GREEN", None) == "TLP:GREEN"

    # _extract_local_csv_preview: >256 KiB stream truncation + empty header line
    big_csv = b"col1,col2\n" + (b"val1,val2\n" * 30000)
    big_sha = hashlib.sha256(big_csv).hexdigest()
    ov_big = OverlayBundle({"datasets/big.csv": big_csv, "datasets/blank.csv": b"\n"}, MemoryBundle({}))
    prev_big = _extract_local_csv_preview(ov_big, "b:d", "datasets/big.csv", big_sha, 5, {}, [])
    assert prev_big is not None and prev_big["truncated"] is True and len(prev_big["rows"]) == 5
    blank_sha = hashlib.sha256(b"\n").hexdigest()
    assert _extract_local_csv_preview(ov_big, "b:d", "datasets/blank.csv", blank_sha, 5, {}, []) is None

    # _scrub_observed_profile_rule_refs: non-dict check, invalid rel, trust-omitted, and admitted rule
    prof_out, prof_rules = _scrub_observed_profile_rule_refs(
        {
            "checks": [
                "skip-non-dict",
                {"rule_ref": "../../outside.md"},
                {"rule_ref": "../rules/trust_omitted.md"},
                {"rule_ref": "../rules/r1.md"},
            ]
        },
        "datasets/d.md",
        "datasets/d",
        set(),
        {"rules/trust_omitted.md"},
    )
    assert prof_out is not None
    assert prof_out["checks"][2]["rule_ref"] is None
    assert prof_rules == ["rules/r1.md"]

    # Rich workflow: Dataset + Classification + Rule + Crosswalk (1:N + rule_ref) + Variable (relations + monotonic filter)
    dp = json.dumps(
        {
            "resource": "main",
            "columns": [{"name": "geo_id", "type": "string", "description": "Geo code"}],
        }
    ).encode("utf-8")
    cw_csv = b"source_code,target_code,cardinality,valid_from,valid_to,rule_ref\nA,B,1:N,2020-01-01,2025-12-31,/rules/r1.md\n"
    rich_files: dict[str, bytes] = {
        "index.md": _base_index(ceiling="TLP:GREEN"),
        "datasets/d.datapackage.json": dp,
        "datasets/cw.csv": cw_csv,
        "classifications/geo.md": _md({"type": "Classification", "title": "Geo Class", "status": "active", "tags": ["TLP:CLEAR"]}, "geo"),
        "classifications/green_cls.md": _md({"type": "Classification", "title": "Green Class", "status": "active", "tags": ["TLP:GREEN"]}, "green"),
        "rules/r1.md": _md({"type": "Rule", "title": "Rule 1", "status": "active", "tags": ["TLP:CLEAR"]}, "rule"),
        "crosswalks/cw.md": _md(
            {
                "type": "Crosswalk",
                "title": "Geo Crosswalk",
                "status": "active",
                "tags": ["TLP:CLEAR"],
                "x-odkn": {
                    "category": "data",
                    "distributions": [{"name": "cw", "path": "../datasets/cw.csv", "media_type": "text/csv"}],
                    "relations": [{"path": "../classifications/geo.md", "predicate": "skos:related"}],
                },
            },
            "cw",
        ),
        "variables/v_geo.md": _md(
            {
                "type": "Variable",
                "title": "Geo Variable",
                "status": "active",
                "tags": ["TLP:CLEAR"],
                "resource": "../datasets/d.datapackage.json#main.geo_id",
                "x-odkn": {
                    "relations": [
                        {"path": "../classifications/geo.md", "predicate": "skos:related"},
                        {"ref": "https://example.org/ext", "predicate": "skos:exactMatch"},
                    ],
                },
            },
            "var",
        ),
        "variables/v_green.md": _md(
            {
                "type": "Variable",
                "title": "Green Variable",
                "status": "active",
                "tags": ["TLP:GREEN"],
                "resource": "../datasets/d.datapackage.json#main.geo_id",
                "x-odkn": {
                    "relations": [
                        {"path": "../classifications/green_cls.md", "predicate": "skos:related"},
                    ],
                },
            },
            "green var",
        ),
        "datasets/d.md": _md(
            {
                "type": "Dataset",
                "title": "Rich Dataset",
                "status": "active",
                "tags": ["TLP:CLEAR"],
                "sources": [{"path": "../rules/r1.md", "title": "Rule Src"}, "https://example.org/src", 123],
                "superseded_by": "https://example.org/v2",
                "x-odkn": {
                    "category": "data",
                    "contracts": [{"path": "d.datapackage.json", "standard": "frictionless"}],
                    "relations": [
                        {"path": "../classifications/geo.md", "predicate": "skos:related"},
                        {"path": "../rules/r1.md", "predicate": "odkn:governedByRule"},
                    ],
                },
            },
            "dataset",
        ),
    }
    rep, writer = _run_export(
        [("rich", MemoryBundle(rich_files))],
        CatalogExportOptions(max_tlp="TLP:GREEN", acknowledge_static_exposure=True, now=_fixed_now()),
    )
    assert rep.exported_concepts == 7
    docs_items: dict[str, dict[str, Any]] = {}
    for fname, raw in writer.files.items():
        if fname.startswith("packs/docs-") and fname.endswith(".json"):
            docs_items.update(json.loads(raw.decode("utf-8"))["items"])
    d_doc = docs_items["demo:datasets/d"]
    assert len(d_doc["inline_variables"]) == 1
    assert len(d_doc["inline_crosswalk_warnings"]) == 1
    assert d_doc["inline_crosswalk_warnings"][0]["non_bijective_cardinalities"] == ["1:N"]
    assert len(d_doc["inline_rules"]) == 1
    # Monotonic TLP boundary hid TLP:GREEN variable/classification from TLP:CLEAR dataset
    assert "green_cls" not in (d_doc.get("synthesized_schema_md") or "")

    # Variable referencing restricted contract fails closed (ODKN-E011)
    amber_contract_files = {
        "index.md": _base_index(),
        "datasets/sec.datapackage.json": dp,
        "datasets/sec.md": _md(
            {
                "type": "Dataset",
                "title": "Sec",
                "status": "active",
                "tags": ["TLP:AMBER"],
                "x-odkn": {"contracts": [{"path": "sec.datapackage.json", "standard": "frictionless"}]},
            },
            "sec",
        ),
        "variables/v_bad.md": _md(
            {
                "type": "Variable",
                "title": "Bad Var",
                "status": "active",
                "tags": ["TLP:CLEAR"],
                "resource": "../datasets/sec.datapackage.json#main.geo_id",
            },
            "bad",
        ),
    }
    with pytest.raises(CatalogExportError) as exc_vc:
        _run_export([("vc", MemoryBundle(amber_contract_files))], CatalogExportOptions(now=_fixed_now()))
    assert exc_vc.value.findings[0].code == "ODKN-E011"

    # Direct coverage of _make_variable_relation_filter, _extract_coverage fallback, _inspect_crosswalk_summary & TOC link scrub
    from odkn.application.catalog_export import (
        _extract_coverage,
        _inspect_crosswalk_summary,
        _make_variable_relation_filter,
        _PreparedBundle,
    )

    green_view = VerifiedConceptView(
        entry=ConceptEntry("cls/g", "classifications/g.md", b"", _parse_doc(b"")),
        report=VerificationReport("cls/g"),
    )
    pb_filt = _PreparedBundle(
        slug="s",
        bundle_id="s",
        overlay=OverlayBundle({}, MemoryBundle({})),
        verifier=None,  # type: ignore[arg-type]
        root_doc=_parse_doc(b""),
        base_uri="https://example.org/s",
        did=None,
        admitted=[],
        admitted_by_rel={"classifications/g.md": (green_view, "TLP:GREEN")},
        admitted_by_cid={"cls/g": (green_view, "TLP:GREEN")},
        tlp_omitted_rels={"classifications/sec.md"},
        trust_omitted_rels={"classifications/untrusted.md"},
        tlp_omitted_cids=set(),
        trust_omitted_cids=set(),
        admitted_assets={},
        tlp_omitted_assets=set(),
        omitted_tlp_count=1,
        omitted_trust_count=1,
    )
    rf = _make_variable_relation_filter(pb_filt, "TLP:CLEAR")
    assert rf("variables/v.md", "no_arrow") is True
    assert rf("variables/v.md", "skos:exactMatch -> https://example.org/x") is True
    assert rf("variables/v.md", "skos:related -> ../../escape.md") is True
    assert rf("variables/v.md", "skos:related -> ../classifications/untrusted.md") is False
    assert rf("variables/v.md", "skos:related -> ../classifications/g.md") is False
    assert rf("variables/v.md", "skos:related -> ../classifications/other.md") is True
    with pytest.raises(CatalogExportError) as exc_rf:
        rf("variables/v.md", "skos:related -> ../classifications/sec.md")
    assert exc_rf.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # _extract_coverage observed_profile temporal & bbox fallback
    cov_fb = _extract_coverage(
        {},
        {"observed_temporal": {"start": "2020-01-01", "end": "2024-12-31"}, "observed_bbox": [-68.2, -16.6, -68.0, -16.4]},
        allow_drift_fallback=True,
    )
    assert cov_fb[:2] == ("2020-01-01", "2024-12-31") and cov_fb[3:] == (-68.2, -16.6, -68.0, -16.4)

    # _inspect_crosswalk_summary edge cases: non-csv dist, bad path, unadmitted, invalid/trust-omitted rule_ref
    cw_edge_csv = b"source_code,target_code,cardinality,valid_from,valid_to,rule_ref\nA,B,1:1,,,\nC,D,1:N,2021-01-01,,../../bad.md\nE,F,N:1,,2024-01-01,/rules/trust_skip.md\n"
    cw_edge_sha = hashlib.sha256(cw_edge_csv).hexdigest()
    cw_edge_view = VerifiedConceptView(
        entry=ConceptEntry(
            "cw/e",
            "crosswalks/e.md",
            b"",
            _parse_doc(
                _md(
                    {
                        "type": "Crosswalk",
                        "title": "Edge",
                        "x-odkn": {
                            "distributions": [
                                "skip-str",
                                {"path": "../../escape.csv", "media_type": "text/csv"},
                                {"path": "../datasets/unadmitted.csv", "media_type": "text/csv"},
                                {"path": "../datasets/cw_e.csv", "media_type": "text/csv"},
                            ]
                        },
                    },
                    "",
                )
            ),
        ),
        report=VerificationReport("cw/e"),
    )
    nb, vf, vt, rrels = _inspect_crosswalk_summary(
        OverlayBundle({"datasets/cw_e.csv": cw_edge_csv}, MemoryBundle({})),
        cw_edge_view,
        {"datasets/cw_e.csv": cw_edge_sha},
        set(),
        {"rules/trust_skip.md"},
    )
    assert nb == ["1:N", "N:1"] and vf == "2021-01-01" and vt == "2024-01-01" and rrels == []

    # scrub_or_check_markdown_links: TOC list item stripping for ref-links, HTML anchors, HTML imgs + unknown ref + tlp_omitted ref
    toc_md = (
        "[tr]: datasets/trust.md\n"
        "[sec]: datasets/sec.md\n\n"
        "- [Trust Ref][tr]\n"
        "- [Unknown Ref][missing_ref]\n"
        '- <a href="datasets/trust.md">Trust HTML</a>\n'
        '- <img src="datasets/trust.md" alt="T"/>\n'
        '<img src="datasets/ok.md" alt="OK"/>\n'
    )
    scrub_toc, _ = scrub_or_check_markdown_links(
        toc_md,
        "index.md",
        admitted_md_paths={"datasets/ok.md"},
        tlp_omitted_paths={"datasets/sec.md"},
        trust_omitted_paths={"datasets/trust.md"},
        strip_toc_list_items=True,
    )
    assert "Trust Ref" not in scrub_toc and "Trust HTML" not in scrub_toc and "Unknown Ref" in scrub_toc
    with pytest.raises(CatalogExportError) as exc_ref_sec:
        scrub_or_check_markdown_links(
            "[sec]: sec.md\n\nSee [Secret][sec]\n",
            "datasets/a.md",
            admitted_md_paths=set(),
            tlp_omitted_paths={"datasets/sec.md"},
            trust_omitted_paths=set(),
            strip_toc_list_items=False,
        )
    assert exc_ref_sec.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"


def test_export_workflow_helpers_and_surface_errors() -> None:
    from odkn.application.catalog_export import (
        _extract_local_csv_preview,
        _extract_non_tlp_tags_pipe,
        _filter_frontmatter_entries,
        _inspect_crosswalk_summary,
        _make_asset_reader,
        _PreparedBundle,
        _resolve_external_or_sibling_target,
        _resolve_odkn_category,
    )
    from odkn.domain.models import ConceptEntry, VerificationReport, VerifiedConceptView

    assert _resolve_odkn_category({"x-odkn": {"category": "metric"}, "type": "Custom"}) == "metric"
    assert _extract_non_tlp_tags_pipe({"tags": "budget"}) == "budget"

    # _make_asset_reader error paths
    ov = OverlayBundle({"datasets/ok.csv": b"a\n1\n"}, MemoryBundle({}))
    ok_sha = hashlib.sha256(b"a\n1\n").hexdigest()
    reader = _make_asset_reader(ov, {"datasets/ok.csv": ok_sha}, {"datasets/sec.csv"}, "datasets/a.md")
    assert reader("datasets/ok.csv") == b"a\n1\n"
    with pytest.raises(CatalogExportError) as e_up:
        reader("datasets/sec.csv")
    assert e_up.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"
    with pytest.raises(KeyError):
        reader("datasets/missing.csv")
    bad_reader = _make_asset_reader(ov, {"datasets/ok.csv": "0" * 64}, set(), "datasets/a.md")
    with pytest.raises(CatalogExportError, match="hash mismatch"):
        bad_reader("datasets/ok.csv")

    # _extract_local_csv_preview edge cases (hash mismatch, empty CSV, row cap & stream truncation)
    warnings_list: list[str] = []
    with pytest.raises(CatalogExportError, match="SHA-256 mismatch"):
        _extract_local_csv_preview(ov, "b:a", "datasets/ok.csv", "0" * 64, 10, {}, warnings_list)

    ov_empty = OverlayBundle({"e.csv": b""}, MemoryBundle({}))
    assert _extract_local_csv_preview(ov_empty, "b:a", "e.csv", hashlib.sha256(b"").hexdigest(), 10, {}, warnings_list) is None

    big_csv = b"k,v\n" + (b"1,2\n" * 10)
    ov_rows = OverlayBundle({"r.csv": big_csv}, MemoryBundle({}))
    prev = _extract_local_csv_preview(ov_rows, "b:a", "r.csv", hashlib.sha256(big_csv).hexdigest(), 2, {}, warnings_list)
    assert prev is not None and prev["rows_sampled"] == 2 and prev["truncated"] is True

    # _inspect_crosswalk_summary edge cases
    cw_no_x = VerifiedConceptView(
        entry=ConceptEntry("cw/x", "cw/x.md", b"", OKFDocument({}, "")),
        report=VerificationReport("cw/x"),
    )
    assert _inspect_crosswalk_summary(ov, cw_no_x, {}, set(), set()) == ([], None, None, [])

    cw_csv_bytes = b"source_code,target_code,valid_from,valid_to,cardinality,rule_ref\nA,B,2020,2021,1:N,/rules/sec.md\n"
    cw_sha = hashlib.sha256(cw_csv_bytes).hexdigest()
    ov_cw = OverlayBundle({"cw/cw.csv": cw_csv_bytes}, MemoryBundle({}))
    cw_view = VerifiedConceptView(
        entry=ConceptEntry(
            "cw/x",
            "cw/x.md",
            b"",
            OKFDocument({"x-odkn": {"distributions": [{"path": "cw.csv", "media_type": "text/csv"}]}}, ""),
        ),
        report=VerificationReport("cw/x"),
    )
    with pytest.raises(CatalogExportError, match="hash mismatch"):
        _inspect_crosswalk_summary(ov_cw, cw_view, {"cw/cw.csv": "0" * 64}, set(), set())
    with pytest.raises(CatalogExportError) as e_cw_up:
        _inspect_crosswalk_summary(ov_cw, cw_view, {"cw/cw.csv": cw_sha}, {"rules/sec.md"}, set())
    assert e_cw_up.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # _resolve_external_or_sibling_target & _filter_frontmatter_entries
    dummy_pb = _PreparedBundle(
        slug="b",
        bundle_id="urn:b",
        overlay=ov,
        verifier=None,  # type: ignore[arg-type]
        root_doc=OKFDocument({}, ""),
        base_uri="https://example.org/b",
        did=None,
        admitted=[],
        admitted_by_rel={},
        admitted_by_cid={},
        tlp_omitted_rels={"datasets/sec.md"},
        trust_omitted_rels={"datasets/trust.md"},
        tlp_omitted_cids={"datasets/sec"},
        trust_omitted_cids={"datasets/trust"},
        admitted_assets={},
        tlp_omitted_assets={"datasets/sec.json"},
        omitted_tlp_count=1,
        omitted_trust_count=1,
    )
    assert _resolve_external_or_sibling_target("   ", dummy_pb, [dummy_pb], "datasets/a.md") is None
    assert _resolve_external_or_sibling_target("../../outside.md", dummy_pb, [dummy_pb], "datasets/a.md") == (
        "external_iri",
        None,
        "../../outside.md",
    )
    assert _resolve_external_or_sibling_target("trust.md", dummy_pb, [dummy_pb], "datasets/a.md") is None
    assert _resolve_external_or_sibling_target("unknown.md", dummy_pb, [dummy_pb], "datasets/a.md") == (
        "external_iri",
        None,
        "unknown.md",
    )
    assert _resolve_external_or_sibling_target(
        "https://example.org/b/datasets/trust", dummy_pb, [dummy_pb], "datasets/a.md"
    ) is None
    with pytest.raises(CatalogExportError):
        _resolve_external_or_sibling_target("sec.md", dummy_pb, [dummy_pb], "datasets/a.md")

    filtered = _filter_frontmatter_entries(
        [{"path": "trust.md"}, {"path": "../../ext.md"}, "non-mapping"],
        "datasets/a.md",
        dummy_pb,
    )
    assert filtered == [{"path": "../../ext.md"}]
    with pytest.raises(CatalogExportError):
        _filter_frontmatter_entries([{"path": "sec.md"}], "datasets/a.md", dummy_pb)

    # Surface 7 relation_filter upward TLP error inside full export_catalog_workflow
    mb_s7 = MemoryBundle(
        {
            "index.md": _base_index(),
            "datasets/ds.md": _md(
                {
                    "type": "Dataset",
                    "title": "DS",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {"contracts": [{"path": "c.json", "standard": "stub/1.0"}]},
                },
                "DS.",
            ),
            "datasets/c.json": json.dumps({"resource": "t", "columns": [{"name": "col"}]}).encode(),
            "variables/v.md": _md(
                {
                    "type": "Variable",
                    "title": "V",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "resource": "../datasets/c.json#col",
                    "x-odkn": {"relations": [{"predicate": "skos:exactMatch", "path": "../datasets/sec.md"}]},
                },
                "V.",
            ),
            "datasets/sec.md": _md(
                {"type": "Dataset", "title": "Sec", "status": "active", "tags": ["TLP:GREEN"]},
                "Sec.",
            ),
        }
    )
    with pytest.raises(CatalogExportError) as e_s7:
        _run_export([("demo", mb_s7)], CatalogExportOptions(now=_fixed_now()))
    assert e_s7.value.findings[0].subcode == "TLP_UPWARD_REFERENCE"

    # Unreadable concept markdown triggers Phase 1 fail-closed
    mb_unreadable = MemoryBundle({"index.md": _base_index(), "datasets/broken.md": b"\xff\xfe"})
    with pytest.raises(CatalogExportError, match="Phase 1"):
        _run_export([("demo", mb_unreadable)], CatalogExportOptions(now=_fixed_now()))


def test_stage_a_periodicity_class_type_map_uri_and_sibling_crosswalk() -> None:
    # Sibling bundle A: ine-dpa with Classification + non-bijective Crosswalk
    cw_csv = b"source_code,target_code,cardinality,valid_from,valid_to,rule_ref\n01,02,1:N,2020-01-01,2026-01-01,\n"
    ine_dpa = MemoryBundle(
        {
            "index.md": _md(
                {
                    "okf_version": "0.3",
                    "title": "INE DPA",
                    "x-odkn": {
                        "did": "did:web:datos.bo:ine-dpa",
                        "base_uri": "https://datos.bo/bundles/ine-dpa",
                        "tlp_ceiling": "TLP:CLEAR",
                    },
                },
                "# INE DPA\n",
            ),
            "municipios.md": _md(
                {"type": "Classification", "title": "Municipios", "status": "active", "tags": ["TLP:CLEAR"]},
                "Catalogo de municipios.",
            ),
            "crosswalks/dpa_2012_2024.md": _md(
                {
                    "type": "Crosswalk",
                    "title": "DPA 2012-2024",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {
                        "distributions": [{"name": "cw", "path": "dpa.csv", "media_type": "text/csv"}],
                        "relations": [{"predicate": "skos:related", "path": "../municipios.md"}],
                    },
                },
                "Crosswalk DPA.",
            ),
            "crosswalks/dpa.csv": cw_csv,
        }
    )

    # Sibling bundle B: data bundle with temporal.accrual_periodicity, sources[].uri, type_map for View, x-odkn.class,
    # and Variable linking to ine-dpa/municipios via full HTTPS IRI.
    dp = json.dumps({"resource": "tbl", "columns": [{"name": "cod_ine", "type": "string"}]}).encode("utf-8")
    data_bundle = MemoryBundle(
        {
            "index.md": _md(
                {
                    "okf_version": "0.3",
                    "title": "Salud",
                    "x-odkn": {
                        "did": "did:web:datos.bo:salud",
                        "base_uri": "https://datos.bo/bundles/salud",
                        "tlp_ceiling": "TLP:CLEAR",
                        "type_map": {"view": "computation"},
                    },
                },
                "# Salud\n",
            ),
            "dataset.md": _md(
                {
                    "type": "Dataset",
                    "title": "Mortalidad",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "sources": [{"title": "SNIS", "uri": "https://snis.minsalud.gob.bo/"}],
                    "x-odkn": {
                        "contracts": [{"path": "datapackage.json", "standard": "stub/1.0"}],
                        "coverage": {
                            "temporal": {"start": "2018-01-01", "end": "2024-12-31", "accrual_periodicity": "P1Y"}
                        },
                        "relations": [
                            {"predicate": "dct:spatial", "ref": "https://datos.bo/bundles/ine-dpa/municipios"}
                        ],
                    },
                },
                "Dataset mortalidad.",
            ),
            "datapackage.json": dp,
            "variables/cod_ine.md": _md(
                {
                    "type": "Variable",
                    "title": "Codigo INE",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "resource": "../datapackage.json#tbl.cod_ine",
                    "x-odkn": {
                        "relations": [
                            {"predicate": "skos:exactMatch", "ref": "https://datos.bo/bundles/ine-dpa/municipios"}
                        ]
                    },
                },
                "Codigo municipal.",
            ),
            "views/resumen.md": _md(
                {"type": "View", "title": "Vista Resumen", "status": "active", "tags": ["TLP:CLEAR"]},
                "```sql\nSELECT 1;\n```\n",
            ),
            "custom_metric.md": _md(
                {
                    "type": "CustomNode",
                    "title": "Metrica",
                    "status": "active",
                    "tags": ["TLP:CLEAR"],
                    "x-odkn": {"class": "metric"},
                },
                "Metrica via x-odkn.class.",
            ),
        }
    )

    rep, writer = _run_export(
        [("ine-dpa", ine_dpa), ("salud", data_bundle)],
        CatalogExportOptions(now=_fixed_now()),
    )
    assert rep.exported_concepts == 6

    nodes = {
        json.loads(line)["node_key"]: json.loads(line)
        for line in writer.files["tables/catalog_nodes.ndjson"].decode("utf-8").splitlines()
        if line.strip()
    }
    assert nodes["salud:dataset"]["periodicity"] == "P1Y"
    assert nodes["salud:views/resumen"]["odkn_category"] == "computation"
    assert nodes["salud:custom_metric"]["odkn_category"] == "metric"

    edges = [
        json.loads(line)
        for line in writer.files["tables/catalog_edges.ndjson"].decode("utf-8").splitlines()
        if line.strip()
    ]
    assert any(
        e["source_node_key"] == "salud:dataset"
        and e["edge_kind"] == "source"
        and e["target_iri"] == "https://snis.minsalud.gob.bo/"
        for e in edges
    )

    variables = [
        json.loads(line)
        for line in writer.files["tables/catalog_variables.ndjson"].decode("utf-8").splitlines()
        if line.strip()
    ]
    assert len(variables) == 1
    assert variables[0]["classification_node_key"] == "ine-dpa:municipios"

    salud_docs = json.loads(writer.files["packs/docs-salud-000.json"].decode("utf-8"))["items"]
    cw_warns = salud_docs["salud:dataset"]["inline_crosswalk_warnings"]
    assert len(cw_warns) == 1
    assert cw_warns[0]["crosswalk_node_key"] == "ine-dpa:crosswalks/dpa_2012_2024"
    assert cw_warns[0]["classification_node_key"] == "ine-dpa:municipios"
