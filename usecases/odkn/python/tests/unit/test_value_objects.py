"""White-box unit tests for ODKN domain Value Objects, StrEnums, MemoryBundle, and pure rules."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from odkn.domain.crosswalk_rules import (
    IntervalRow,
    check_non_overlap,
    intervals_overlap,
    is_csv_distribution,
    is_formula_cell,
    iter_local_csv_distributions,
    sweep_line_weights,
)
from odkn.domain.drift_rules import _shed_observed_profile, is_temporal_order_valid, is_valid_wgs84_bbox
from odkn.domain.memory_bundle import MemoryBundle, OverlayBundle
from odkn.domain.models import (
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_CUSTODIAN,
    ATTESTATION_ROLE_OBSERVER,
    ROLE_BUNDLE_MAINTAINER,
    ROLE_CLI_EXECUTOR_SIGNER,
    ROLE_CONCEPT_SIGNER,
    ROLE_GOVERNANCE_SIGNER,
    ROLE_OPS_SIGNER,
    SEVERITY_ERROR,
    SEVERITY_INFO,
    SEVERITY_WARNING,
    WRAPPER_PROVENANCE_OFFICIAL,
    WRAPPER_PROVENANCE_THIRD_PARTY,
    AccessKind,
    AccessTierHint,
    AttestationRole,
    AttributionResult,
    BundleSizeLimitError,
    ConceptEntry,
    ContractField,
    CryptoTier,
    DriftStatus,
    EntityType,
    Finding,
    MinTrustProfile,
    NodeTrustConfig,
    OKFDocument,
    Severity,
    SignerRole,
    TLPLevel,
    TrustTier,
    VariableBinding,
    VerificationReport,
    VerifiedConceptView,
    VerifyConceptResult,
    WrapperProvenance,
    sort_findings,
)
from odkn.domain.okf_rules import (
    dsse_pae,
    extract_xodkn_local_paths,
    format_rfc3339_utc,
    is_concept_frontmatter,
    is_reserved_nav_path,
    parse_timestamp,
    resolve_bundle_path,
    sha256_hex,
    validate_concept_id,
)
from odkn.domain.ports import (
    ContractAdapterRegistry,
    ProfilerRegistry,
)
from odkn.domain.schema_markdown import (
    extract_variable_relations,
    render_schema_markdown,
    sanitize_cell,
    split_variable_resource_ref,
    update_variables_index_markdown,
)
from odkn.domain.security import scan_ipi, scan_pii
from odkn.domain.tlp import (
    TLP_AMBER,
    TLP_AMBER_STRICT,
    TLP_CLEAR,
    TLP_GREEN,
    TLP_RED,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    is_restricted_tlp,
    parse_tlp,
    tlp_rank,
)
from odkn.domain.value_objects import (
    BundleRelPath,
    ConceptId,
    HalfOpenInterval,
    SecurityClassification,
    Sha256Digest,
    Timestamp,
)


def test_concept_id_and_bundle_rel_path_validation() -> None:
    cid = ConceptId("datasets/censo_2024.v1-a")
    assert str(cid) == "datasets/censo_2024.v1-a"
    validate_concept_id("datasets/censo_2024")

    for bad_id in ("", ".", "..", ".hidden", "datasets/.secret", "datasets/../escape", "a//b", "bad space"):
        with pytest.raises(ValueError):
            ConceptId(bad_id)
        with pytest.raises(ValueError):
            validate_concept_id(bad_id)

    rel = BundleRelPath.resolve("datasets/sub/item.md", "../contracts/schema.yaml")
    assert str(rel) == "datasets/contracts/schema.yaml"
    assert resolve_bundle_path("datasets/sub/item.md", "/assets/data.csv") == "assets/data.csv"

    for bad_path in ("", " ", "a\\b", "../outside.csv", "../../etc/passwd", "."):
        with pytest.raises(ValueError):
            BundleRelPath(bad_path)
    with pytest.raises(ValueError):
        BundleRelPath.resolve("datasets/item.md", "../../outside.csv")


def test_sha256_digest_normalization_and_validation() -> None:
    upper = "A" * 64
    dig = Sha256Digest(upper)
    assert str(dig) == "a" * 64
    assert Sha256Digest.from_bytes(b"odkn").value == sha256_hex(b"odkn")
    for bad in ("", "abc", "g" * 64, "a" * 63):
        with pytest.raises(ValueError):
            Sha256Digest(bad)


def test_timestamp_strict_rfc3339_and_naive_csv_opt_in() -> None:
    ts_z = Timestamp.parse("2026-06-30T14:00:00Z")
    ts_off = Timestamp.parse("2026-06-30T10:00:00-04:00")
    assert ts_z == ts_off
    assert ts_z.to_rfc3339() == "2026-06-30T14:00:00Z"
    assert str(ts_z) == "2026-06-30T14:00:00Z"

    ts_frac = Timestamp.parse("2026-06-30T14:00:00.125000Z")
    assert ts_frac.to_rfc3339() == "2026-06-30T14:00:00.125Z"
    assert Timestamp.parse(ts_frac.to_rfc3339()) == ts_frac

    ts_date = Timestamp.parse("2026-06-30")
    assert ts_date.to_rfc3339() == "2026-06-30T00:00:00Z"
    assert Timestamp.parse(date(2026, 6, 30)) == ts_date
    assert Timestamp.parse(datetime(2026, 6, 30, 10, 0, tzinfo=timezone(timedelta(hours=-4)))) == ts_z

    # Strict mode rejects naive strings, compact ISO-8601, and naive datetime objects
    for invalid in ("", "not-a-date", "2026-06-30T14:00:00", "2026-06-30 14:00:00", "20260630T140000Z"):
        with pytest.raises(ValueError):
            Timestamp.parse(invalid)
        assert parse_timestamp(invalid) is None
    assert parse_timestamp(None) is None
    with pytest.raises(ValueError):
        Timestamp.parse(datetime(2026, 6, 30, 14, 0))
    with pytest.raises(ValueError):
        Timestamp(datetime(2026, 6, 30, 14, 0))
    with pytest.raises(ValueError):
        Timestamp.parse(12345)  # type: ignore[arg-type]

    # Opt-in naive UTC mode for CSVDistributionProfiler
    naive_csv = Timestamp.parse("2026-06-30 14:00:00", allow_naive_utc=True)
    assert naive_csv == ts_z
    assert Timestamp.parse(datetime(2026, 6, 30, 14, 0), allow_naive_utc=True) == ts_z
    assert format_rfc3339_utc(ts_z.dt) == "2026-06-30T14:00:00Z"


def test_half_open_interval_and_security_classification_semilattice() -> None:
    t1 = Timestamp.parse("2026-01-01")
    t2 = Timestamp.parse("2026-06-01")
    t3 = Timestamp.parse("2027-01-01")

    iv1 = HalfOpenInterval(t1, t2)
    iv2 = HalfOpenInterval(t2, t3)
    iv_inf = HalfOpenInterval(t2, None)
    assert not iv1.overlaps(iv2)
    assert iv2.overlaps(iv_inf)
    assert iv1.contains(t1)
    assert not iv1.contains(t2)
    assert iv_inf.contains(t3)

    with pytest.raises(ValueError):
        HalfOpenInterval(t2, t1)
    with pytest.raises(ValueError):
        HalfOpenInterval(t1, t1)

    c_clear = SecurityClassification("TLP:CLEAR", restricted=False, allow_external_llm_context=True)
    c_green = SecurityClassification("TLP:GREEN", restricted=False, allow_external_llm_context=False)
    c_amber = SecurityClassification("TLP:AMBER", restricted=True, allow_external_llm_context=False)

    joined = c_clear.join(c_green)
    assert joined == SecurityClassification("TLP:GREEN", restricted=False, allow_external_llm_context=False)
    assert joined.join(c_amber) == c_amber
    assert c_amber.join(c_clear) == c_clear.join(c_amber)
    with pytest.raises(ValueError):
        SecurityClassification("tlp:invalid")


def test_all_twelve_strenums_and_legacy_constant_aliases() -> None:
    assert ROLE_CONCEPT_SIGNER is SignerRole.CONCEPT_SIGNER
    assert ROLE_BUNDLE_MAINTAINER is SignerRole.BUNDLE_MAINTAINER
    assert ROLE_OPS_SIGNER is SignerRole.OPS_SIGNER
    assert ROLE_GOVERNANCE_SIGNER is SignerRole.GOVERNANCE_SIGNER
    assert ROLE_CLI_EXECUTOR_SIGNER is SignerRole.CLI_EXECUTOR_SIGNER
    assert ATTESTATION_ROLE_CUSTODIAN is AttestationRole.CUSTODIAN
    assert ATTESTATION_ROLE_CURATOR is AttestationRole.CURATOR
    assert ATTESTATION_ROLE_OBSERVER is AttestationRole.OBSERVER
    assert SEVERITY_ERROR is Severity.ERROR
    assert SEVERITY_WARNING is Severity.WARNING
    assert SEVERITY_INFO is Severity.INFO
    assert WRAPPER_PROVENANCE_OFFICIAL is WrapperProvenance.OFFICIAL_CUSTODIAN
    assert WRAPPER_PROVENANCE_THIRD_PARTY is WrapperProvenance.THIRD_PARTY_ADAPTER
    assert TLP_CLEAR is TLPLevel.CLEAR
    assert TLP_GREEN is TLPLevel.GREEN
    assert TLP_AMBER is TLPLevel.AMBER
    assert TLP_AMBER_STRICT is TLPLevel.AMBER_STRICT
    assert TLP_RED is TLPLevel.RED

    # JSON serialization and string equality without mappers
    payload = {
        "profile": MinTrustProfile.REGULATED,
        "entity": EntityType.INSTITUTION,
        "crypto": CryptoTier.INSTITUTION_SIGNED,
        "trust": TrustTier.HUMAN_REVIEWED,
        "tier": AccessTierHint.L3,
        "kind": AccessKind.DATA_SERVICE,
        "drift": DriftStatus.OK,
    }
    dumped = json.loads(json.dumps(payload))
    assert dumped["profile"] == "regulated"
    assert dumped["kind"] == "data-service"


def test_memory_bundle_and_overlay_bundle_contracts() -> None:
    mem = MemoryBundle({"/index.md": b"hello", "assets/big.csv": b"0123456789"})
    assert mem.is_immutable is True
    assert mem.exists("index.md")
    assert not mem.exists("../escape")
    assert mem.list_files("assets") == ["assets/big.csv"]
    blob, digest = mem.read_verified_blob("index.md")
    assert blob == b"hello" and len(digest) == 64

    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        mem.read_bytes("assets/big.csv", max_bytes=4)
    with pytest.raises(FileNotFoundError):
        mem.read_bytes("missing.txt")

    with mem.open_bounded_stream("assets/big.csv", max_bytes=4) as bs:
        assert bs.total_size == 10
        assert bs.truncated is True
        assert bs.stream.read() == b"0123"
    with mem.open_bounded_stream("index.md", max_bytes=10) as bs2:
        assert bs2.truncated is False
        assert bs2.stream.read() == b"hello"

    overlay = OverlayBundle(
        {"index.md": b"verified-index"},
        mem,
        rejected_paths={"oversize.md"},
    )
    assert overlay.read_bytes("index.md") == b"verified-index"
    assert overlay.read_bytes("assets/big.csv") == b"0123456789"
    assert overlay.exists("oversize.md")
    assert not overlay.exists("../escape")
    assert overlay.list_files(".") == ["assets/big.csv", "index.md", "oversize.md"]
    assert overlay.list_files("assets") == ["assets/big.csv"]
    assert overlay.sha256_file("index.md") == Sha256Digest.from_bytes(b"verified-index").value
    assert overlay.sha256_file("assets/big.csv") == mem.sha256_file("assets/big.csv")
    assert overlay.read_verified_blob("index.md")[0] == b"verified-index"
    assert overlay.read_verified_blob("assets/big.csv")[0] == b"0123456789"
    with overlay.open_bounded_stream("index.md", max_bytes=4) as obs1:
        assert obs1.truncated is True and obs1.stream.read() == b"veri"
    with overlay.open_bounded_stream("index.md", max_bytes=50) as obs2:
        assert obs2.truncated is False and obs2.stream.read() == b"verified-index"
    with overlay.open_bounded_stream("assets/big.csv", max_bytes=4) as obs3:
        assert obs3.truncated is True and obs3.stream.read() == b"0123"
    assert "oversize.md" in overlay.rejected_paths
    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        overlay.read_bytes("index.md", max_bytes=3)
    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        overlay.read_verified_blob("index.md", max_bytes=3)
    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        overlay.read_bytes("oversize.md")
    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        overlay.read_verified_blob("oversize.md")


def test_scanners_tlp_okf_schema_drift_and_crosswalk_domain_helpers() -> None:
    assert scan_ipi("normal markdown") == ""
    assert "HTML comment" in scan_ipi("text <!-- hidden -->")
    assert "zero-width" in scan_ipi("a\u200bb")
    assert "bidirectional" in scan_ipi("a\u202eb")
    assert "Unicode tag" in scan_ipi("a\U000e0001b")

    assert scan_pii("id,amount\n1,100\n") == ""
    assert "email" in scan_pii("id,notes\n1,user@example.org\n")
    assert "sensitive column" in scan_pii("id,email\n1,none\n")
    assert "Luhn-valid" in scan_pii("id,card\n1,4532015112830366\n")

    assert parse_tlp("TLP:AMBER") == ("TLP:AMBER", 3, True)
    assert parse_tlp("tlp:amber") == ("", 0, False)
    assert is_restricted_tlp("TLP:AMBER") is True
    assert tlp_rank("TLP:CLEAR") == 1
    assert extract_tlp_tags({"tags": ["odkn", "TLP:GREEN", "tlp:bad"]}) == (["TLP:GREEN"], ["tlp:bad"])
    assert extract_bundle_tlp_ceiling({"x-odkn": {"tlp_ceiling": "TLP:AMBER"}}) == ("TLP:AMBER", True)

    assert is_reserved_nav_path("index.md") is True
    assert is_reserved_nav_path("variables/index.md") is True
    assert is_reserved_nav_path("variables/index.md", allow_typed_subdir_index=True) is False
    assert is_reserved_nav_path("sub/log.md") is True
    assert is_reserved_nav_path("datasets/censo.md") is False
    assert is_concept_frontmatter({"type": "Dataset"}) is True
    assert is_concept_frontmatter({"title": "No Type"}) is False
    assert dsse_pae("text/plain", b"abc") == b"DSSEv1 10 text/plain 3 abc"

    fm_paths = {
        "superseded_by": "v2.md",
        "x-odkn": {"contracts": [{"path": "../schemas/s.yaml"}], "distributions": [{"ref": "https://x.org/a.csv"}]},
    }
    assert extract_xodkn_local_paths("datasets/v1.md", fm_paths, include_superseded_by=False) == [
        ("../schemas/s.yaml", "schemas/s.yaml")
    ]
    assert extract_xodkn_local_paths("datasets/v1.md", fm_paths, include_superseded_by=True) == [
        ("v2.md", "datasets/v2.md"),
        ("../schemas/s.yaml", "schemas/s.yaml"),
    ]

    assert is_valid_wgs84_bbox([-69.6, -22.9, -57.4, -9.6]) is True
    assert is_valid_wgs84_bbox([-69.6, 10.0, -57.4, -9.6]) is False
    assert is_temporal_order_valid("2025-01-01", "2026-01-01") is True
    assert is_temporal_order_valid("2026-01-01", "2025-01-01") is False

    big_profile = {
        "profiled_at": "2026-12-03T12:00:00Z",
        "row_count": 10,
        "byte_size": 100,
        "checks": [{"rule_id": f"r{i}", "status": "warn", "severity": "warning"} for i in range(60)],
        "gap_intervals": [["2025-01-01", "2025-01-02"] for _ in range(60)],
    }
    shed = _shed_observed_profile(big_profile, max_bytes=400)
    assert len(json.dumps(shed, separators=(",", ":")).encode()) <= 400
    assert shed.get("gaps_truncated") is True

    sanitized = sanitize_cell("### `col` | <!<!------> <script>")
    assert "<!--" not in sanitized and "-->" not in sanitized
    assert sanitized == "'col' \\|  &lt;script&gt;"
    assert split_variable_resource_ref("variables/v.md", "../contracts/dp.yaml#res/col") == (
        "contracts/dp.yaml",
        "res/col",
    )
    assert split_variable_resource_ref("variables/v.md", "../../escape.yaml#res/col") == ("", "")
    cf = ContractField("contracts/dp.yaml", "res", "col", "string", True, "A" * 200, "date")
    assert len(cf.description) == 160
    md = render_schema_markdown(
        [cf],
        {("res", "col"): VariableBinding("variables/v.md", extract_variable_relations({"x-odkn": {"relations": [{"predicate": "skos:exactMatch", "ref": "ex:code"}]}}))},
        derived_notice=True,
    )
    spliced = update_variables_index_markdown("# Variables\n\n```md\n## Schema Index\n```\n", md)
    assert update_variables_index_markdown(spliced, md) == spliced

    assert is_formula_cell("=SUM(A1)") is True
    assert is_formula_cell("-12.5") is False
    assert is_formula_cell("-1+HYPERLINK()") is True
    assert is_csv_distribution({"path": "a.csv"}) is True
    entry = ConceptEntry("crosswalks/cw", "crosswalks/cw.md", b"", OKFDocument({"x-odkn": {"distributions": [{"path": "cw.csv"}]}}))
    assert iter_local_csv_distributions(entry) == ["cw.csv"]
    assert intervals_overlap(datetime(2025, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, tzinfo=UTC), None) is False
    r1 = IntervalRow(2, "A", "B", datetime(2025, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, tzinfo=UTC), "1:N", None, False, True)
    assert check_non_overlap([r1, r1], concept_id="cw", csv_rel="cw.csv", label="A")
    assert sweep_line_weights([r1], concept_id="cw", csv_rel="cw.csv", source_label="A")[0].subcode == "CROSSWALK_WEIGHT_MISSING"

    # Model serialization and registry checks
    f_list = sort_findings([Finding("ODKN-W001", SEVERITY_WARNING, "b"), Finding("ODKN-E001", SEVERITY_ERROR, "a")])
    assert f_list[0].code == "ODKN-E001"
    rep = VerificationReport("datasets/x", verified_attributions=[AttributionResult("localpubkey", "ed25519:aa", "institution", "valid", True, ["concept_signer"], "2027-01-01T00:00:00Z")], diagnostics=f_list)
    vcr = VerifyConceptResult("datasets/x", True, concept_report=rep, snapshot_valid_end="2027-01-01T00:00:00Z", error="note")
    assert vcr.to_dict()["concept_report"]["crypto_tier"] == "unsigned"
    view = VerifiedConceptView(entry=entry, report=rep, allow_external_llm_context=False)
    assert view.allow_external_llm is False
    cfg = NodeTrustConfig.from_dict({"providers": {"localpubkey": {"enabled": True, "roles": ["concept_signer"]}}})
    assert cfg.to_dict()["providers"]["localpubkey"]["enabled"] is True

    creg = ContractAdapterRegistry()
    preg = ProfilerRegistry()
    with pytest.raises(TypeError):
        creg.register(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        preg.register(object())  # type: ignore[arg-type]

    # Additional domain edge branches (drift_rules, schema_markdown, tlp, ports, okf_rules)
    assert is_valid_wgs84_bbox([1, 2]) is False
    assert is_valid_wgs84_bbox([True, 0, 0, 0]) is False
    with pytest.raises(ValueError, match="still exceeds"):
        _shed_observed_profile({"profiled_at": "2026-12-03T12:00:00Z", "big": "x" * 200}, max_bytes=30)

    assert extract_variable_relations({"x-odkn": "bad"}) == ()
    assert extract_variable_relations({"x-odkn": {"relations": "bad"}}) == ()
    assert (
        extract_variable_relations(
            {"x-odkn": {"relations": ["bad", {"predicate": "other:pred"}, {"predicate": "skos:exactMatch", "ref": ""}]}}
        )
        == ()
    )
    assert split_variable_resource_ref("variables/v.md", None) == ("", "")
    assert split_variable_resource_ref("variables/v.md", "https://ex.org/c.json#col") == ("", "")
    assert split_variable_resource_ref("variables/v.md", "#onlyfrag") == ("", "")
    with pytest.raises(ValueError, match="IPI post-condition"):
        render_schema_markdown([ContractField("c.json", "res", "col\u200bname", "string", True)])
    assert update_variables_index_markdown("", "## Schema Index\n") == "## Schema Index\n"

    assert extract_tlp_tags({"tags": 123}) == ([], [])
    assert extract_bundle_tlp_ceiling(None) == ("", False)
    assert extract_bundle_tlp_ceiling({"x-odkn": {}}) == ("", False)
    assert extract_xodkn_local_paths("datasets/x.md", {"superseded_by": "../escape/../..", "x-odkn": "bad"}, include_superseded_by=True) == []
