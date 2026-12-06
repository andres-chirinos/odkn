"""Integration tests for _schemas/ byte parity, locatorRef SSRF grammar, GLOSSARY.md, and METHODOLOGY.md."""

from __future__ import annotations

from pathlib import Path

from odkn import (
    AccessKind,
    AccessTierHint,
    AttestationRole,
    CryptoTier,
    DriftStatus,
    EntityType,
    MinTrustProfile,
    Severity,
    SignerRole,
    TLPLevel,
    TrustTier,
    WrapperProvenance,
    parse_document,
)
from odkn.adapters.jsonschema_validator import (
    SCHEMA_NAMES,
    default_schema_dir,
    load_default_validator,
)


def test_schemas_in_sync_with_repository(odkn_spec_root: Path) -> None:
    canonical_dir = default_schema_dir()
    assert canonical_dir == odkn_spec_root / "schema"
    packaged_dir = Path(__file__).resolve().parents[2] / "src" / "odkn" / "_schemas"
    canonical_files = sorted(p.name for p in canonical_dir.glob("*.schema.json"))
    packaged_files = sorted(p.name for p in packaged_dir.glob("*.schema.json"))
    assert canonical_files == packaged_files
    assert len(canonical_files) == 10
    for name in canonical_files:
        assert (canonical_dir / name).read_bytes() == (packaged_dir / name).read_bytes()
    for active in SCHEMA_NAMES:
        assert load_default_validator(active) is not None


def test_locator_ref_grammar_allows_https_curie_percent_encoded_and_blocks_ssrf() -> None:
    schema = load_default_validator("odkn-access-descriptor")

    def _make_doc(dref: str) -> dict[str, object]:
        return {
            "schema_version": "0.3",
            "concept_id": "datasets/x",
            "resources": [
                {
                    "id": "r0",
                    "access_kind": "tabular-descriptor",
                    "distribution_ref": dref,
                    "connector_id": "duckdb-tabular",
                    "max_bytes_hint": 100,
                }
            ],
        }

    for valid in (
        "https://datos.gob.bo/serie.parquet",
        "ine:datasets/poblacion.parquet",
        "assets/serie%202026.parquet",
        "data/file_1.csv",
    ):
        assert list(schema.iter_errors(_make_doc(valid))) == [], f"should allow {valid}"

    for invalid in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "/etc/passwd",
        "../secret.parquet",
        "ftp://example.org/a.csv",
    ):
        assert list(schema.iter_errors(_make_doc(invalid))) != [], f"should reject {invalid}"


def test_glossary_and_methodology_okf_frontmatter_and_twelve_strenum_parity(odkn_spec_root: Path) -> None:
    methodology_doc = parse_document((odkn_spec_root / "METHODOLOGY.md").read_bytes())
    assert methodology_doc.frontmatter.get("type") == "Reference"

    glossary_raw = (odkn_spec_root / "GLOSSARY.md").read_bytes()
    glossary_doc = parse_document(glossary_raw)
    assert glossary_doc.frontmatter.get("type") == "Reference"
    text = glossary_raw.decode("utf-8")

    # Verify all 12 domain StrEnums match GLOSSARY.md (exempting runtime-only DriftStatus.UNKNOWN = "unknown")
    all_enum_classes = (
        MinTrustProfile,
        SignerRole,
        AttestationRole,
        EntityType,
        CryptoTier,
        TrustTier,
        WrapperProvenance,
        AccessTierHint,
        AccessKind,
        DriftStatus,
        TLPLevel,
        Severity,
    )
    for enum_cls in all_enum_classes:
        for member in enum_cls:
            if enum_cls is DriftStatus and member is DriftStatus.UNKNOWN:
                continue
            assert str(member) in text, (
                f"Expected {enum_cls.__name__}.{member.name} ({str(member)!r}) in usecases/odkn/GLOSSARY.md"
            )


def test_generated_api_reference_in_sync_with_live_code(tmp_path: Path) -> None:
    """Verify API_REFERENCE.md matches scripts/generate_reference.py --check byte-for-byte."""
    import importlib.util

    pkg_root = Path(__file__).resolve().parents[2]
    script_path = pkg_root / "scripts" / "generate_reference.py"
    ref_path = pkg_root / "API_REFERENCE.md"
    assert script_path.is_file()
    assert ref_path.is_file()

    spec = importlib.util.spec_from_file_location("_odkn_gen_ref", script_path)
    assert spec is not None and spec.loader is not None
    gen_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_mod)

    assert gen_mod.main(["--check", "--output", str(ref_path)]) == 0
    stale_copy = tmp_path / "stale_ref.md"
    stale_copy.write_text("# Stale\n", encoding="utf-8")
    assert gen_mod.main(["--check", "--output", str(stale_copy)]) == 1
