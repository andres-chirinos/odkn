"""Integration tests for _schemas/ parity, locatorRef SSRF, GLOSSARY/METHODOLOGY, API_REFERENCE, and agent_worktree."""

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
    load_def_validator,
    load_default_validator,
)


def test_schemas_in_sync_with_repository(odkn_spec_root: Path) -> None:
    canonical_dir = default_schema_dir()
    assert canonical_dir == odkn_spec_root / "schema"
    packaged_dir = Path(__file__).resolve().parents[2] / "src" / "odkn" / "_schemas"
    canonical_files = sorted(p.name for p in canonical_dir.glob("*.schema.json"))
    packaged_files = sorted(p.name for p in packaged_dir.glob("*.schema.json"))
    assert canonical_files == packaged_files
    assert len(canonical_files) == 11
    for name in canonical_files:
        assert (canonical_dir / name).read_bytes() == (packaged_dir / name).read_bytes()
    for active in SCHEMA_NAMES:
        assert load_default_validator(active) is not None


def test_catalog_export_schema_contract_and_sanitization_defs() -> None:
    manifest_v = load_default_validator("odkn-catalog-export")
    zero_hash = "0" * 64
    valid_manifest: dict[str, object] = {
        "catalog_format_version": "1.0.0",
        "okf_schema_version": "0.3",
        "odkn_version": "0.5.0",
        "generated_at": "2026-12-07T00:00:00Z",
        "max_tlp": "TLP:CLEAR",
        "exported_tlp_ceiling": "TLP:CLEAR",
        "min_trust": "discovery",
        "bundles": [
            {
                "bundle_slug": "demo_bundle",
                "bundle_id": "https://example.org/demo",
                "title": "Demo",
                "overview_markdown": "",
                "concept_count": 1,
                "snapshot_valid_end": None,
            }
        ],
        "table_schemas": {
            "bundle_summaries": [{"name": "bundle_slug", "type": "utf8", "nullable": False}],
            "catalog_nodes": [{"name": "node_key", "type": "utf8", "nullable": False}],
            "catalog_edges": [{"name": "edge_id", "type": "utf8", "nullable": False}],
            "catalog_variables": [{"name": "variable_row_key", "type": "utf8", "nullable": False}],
        },
        "tables": {
            t: {"ndjson": f"tables/{t}.ndjson", "csv": None, "sha256": zero_hash, "csv_sha256": None, "rows": 0}
            for t in ("bundle_summaries", "catalog_nodes", "catalog_edges", "catalog_variables")
        },
        "packs": {"docs": [], "previews": []},
        "discovery": {
            "catalog_jsonld": {"path": "discovery/catalog.jsonld", "sha256": zero_hash, "segmented": False, "segments": []},
            "well_known_odkn": {"path": "discovery/.well-known/odkn.json", "sha256": zero_hash},
            "llms_txt": {"path": "discovery/llms.txt", "sha256": zero_hash},
            "llms_full_txt": {"path": "discovery/llms-full.txt", "sha256": zero_hash, "segmented": False, "segments": []},
        },
    }
    assert list(manifest_v.iter_errors(valid_manifest)) == []

    bad_manifest = dict(valid_manifest)
    bad_manifest["catalog_format_version"] = "2.0.0"
    assert list(manifest_v.iter_errors(bad_manifest)) != []

    node_v = load_def_validator("odkn-catalog-export", "catalogNodeRow")
    base_node: dict[str, object] = {
        "node_key": "demo:datasets/a",
        "bundle_slug": "demo",
        "concept_id": "datasets/a",
        "rel_path": "datasets/a.md",
        "title": "A",
        "summary": "Summary A",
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
        "bbox_west": None,
        "bbox_south": None,
        "bbox_east": None,
        "bbox_north": None,
        "tags_pipe": "",
        "doc_pack": "packs/docs-demo-000.json",
        "preview_pack": None,
    }
    for tier, rights in ((None, "PUBLIC"), ("L0", "PUBLIC"), ("L2", "NON_PUBLIC")):
        row = dict(base_node, access_tier_hint=tier, access_rights=rights)
        assert list(node_v.iter_errors(row)) == [], f"failed for tier={tier}"
    assert list(node_v.iter_errors(dict(base_node, access_rights="INVALID"))) != []

    doc_v = load_def_validator("odkn-catalog-export", "docItem")
    sanitized_doc: dict[str, object] = {
        "node_key": "demo:datasets/a",
        "bundle_slug": "demo",
        "concept_id": "datasets/a",
        "markdown_body": "Body",
        "labels": {},
        "distributions": [],
        "contracts": [],
        "access_descriptor": None,
        "governance_hint": {
            "schema_version": "0.3",
            "concept_id": "datasets/a",
            "authoritative": False,
            "access_tier_hint": "L0",
            "client_guardrails": {"allow_external_llm_context": True},
            "enforcement": None,
            "has_odrl_policy": False,
            "odrl_policy_sha256": None,
        },
        "observed_profile": None,
        "synthesized_schema_markdown": "",
        "extensions": {},
        "code_blocks": [],
        "computation": None,
        "attributions": [],
        "inline_variables": [],
        "inline_crosswalk_warnings": [],
        "inline_rules": [],
    }
    assert list(doc_v.iter_errors(sanitized_doc)) == []
    leaked_pii_doc = dict(sanitized_doc)
    leaked_pii_doc["governance_hint"] = {
        **sanitized_doc["governance_hint"],  # type: ignore[dict-item]
        "client_guardrails": {"allow_external_llm_context": True, "has_personal_data": True},
    }
    assert list(doc_v.iter_errors(leaked_pii_doc)) != []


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


def test_pyproject_version_parity_and_agent_worktree_confinement(tmp_path: Path) -> None:
    """Verify pyproject.toml == ODKN_VERSION and agent_worktree.py symlink/flag/lifecycle safety."""
    import importlib.util
    import subprocess
    import tomllib

    import pytest

    from odkn import ODKN_VERSION, SCHEMA_VERSION

    pkg_root = Path(__file__).resolve().parents[2]
    pyproj = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["version"] == ODKN_VERSION
    assert SCHEMA_VERSION == "0.3"

    wt_script = pkg_root / "scripts" / "agent_worktree.py"
    spec = importlib.util.spec_from_file_location("_odkn_agent_wt", wt_script)
    assert spec is not None and spec.loader is not None
    wt_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wt_mod)

    assert wt_mod.branch_to_worktree_slug("feat/adapters-parquet") == "feat--adapters-parquet"
    assert wt_mod.branch_to_worktree_slug("feat/x") == "feat--x"
    confined = wt_mod.resolve_confined_worktree_path(tmp_path, "rfc/shacl-validation")
    assert confined == (tmp_path / ".worktrees" / "rfc--shacl-validation").resolve()

    for bad_branch in (
        "main",
        "unknown/foo",
        "feat/nested/slash",
        "feat/../escape",
        "feat/UPPER",
        "feat/trailing-",
        "feat/x.lock",
    ):
        with pytest.raises(ValueError):
            wt_mod.validate_agent_branch_name(bad_branch)
    for bad_slug in ("../escape", "..", "", "sub/dir", "-flag", "BadUpper", "x.lock"):
        with pytest.raises(ValueError):
            wt_mod.resolve_confined_worktree_path(tmp_path, bad_slug)

    # Reject symlinked .worktrees directory
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_repo = tmp_path / "sym_repo"
    sym_repo.mkdir()
    (sym_repo / ".worktrees").symlink_to(outside)
    with pytest.raises(ValueError, match="symlinked"):
        wt_mod.resolve_confined_worktree_path(sym_repo, "feat/demo")

    # End-to-end create / list --json / reuse guard / flag injection guard / remove over temp git repo
    git_repo = tmp_path / "git_repo"
    git_repo.mkdir()
    init_res = subprocess.run(["git", "init", "-b", "main", str(git_repo)], capture_output=True, check=False)
    if init_res.returncode == 0:
        subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "t@example.org"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "Test"], check=True)
        (git_repo / "README.md").write_text("# Test\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(git_repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "commit", "-m", "init"], check=True)

        assert wt_mod.main(["create", "feat/demo-task", "--base=--detach"], start_dir=git_repo) == 2
        assert wt_mod.main(["create", "feat/demo-task"], start_dir=git_repo) == 0
        assert "/.worktrees/" in (git_repo / ".git" / "info" / "exclude").read_text(encoding="utf-8")
        # Duplicate branch fails closed without --reuse-existing
        assert wt_mod.main(["remove", "feat/demo-task"], start_dir=git_repo) == 0
        assert wt_mod.main(["create", "feat/demo-task"], start_dir=git_repo) == 1
        assert wt_mod.main(["create", "feat/demo-task", "--reuse-existing"], start_dir=git_repo) == 0
        assert wt_mod.main(["list", "--json"], start_dir=git_repo) == 0
        assert wt_mod.main(["remove", "feat/demo-task"], start_dir=git_repo) == 0


def test_pypi_metadata_py_typed_and_release_script_helpers(tmp_path: Path) -> None:
    """Verify PEP 561 py.typed, PyPI pyproject metadata, and scripts/release.py helpers."""
    import importlib.util
    import tomllib

    import pytest

    pkg_root = Path(__file__).resolve().parents[2]
    assert (pkg_root / "src" / "odkn" / "py.typed").is_file()

    pyproj = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
    proj = pyproj["project"]
    assert proj["name"] == "odkn"
    assert proj["readme"] == "README.md"
    assert "Typing :: Typed" in proj["classifiers"]
    assert "Repository" in proj["urls"] and "Documentation" in proj["urls"]

    rel_script = pkg_root / "scripts" / "release.py"
    spec = importlib.util.spec_from_file_location("_odkn_release", rel_script)
    assert spec is not None and spec.loader is not None
    rel_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rel_mod)

    assert rel_mod.validate_semver("v0.5.1") == "0.5.1"
    with pytest.raises(ValueError):
        rel_mod.validate_semver("0.5")

    fake_pkg = tmp_path / "pkg"
    (fake_pkg / "src" / "odkn" / "domain").mkdir(parents=True)
    (fake_pkg / "pyproject.toml").write_text('[project]\nname = "odkn"\nversion = "0.5.0"\n', encoding="utf-8")
    (fake_pkg / "src" / "odkn" / "domain" / "models.py").write_text('ODKN_VERSION = "0.5.0"\n', encoding="utf-8")
    rel_mod.bump_python_version_files(fake_pkg, "0.6.0")
    assert 'version = "0.6.0"' in (fake_pkg / "pyproject.toml").read_text(encoding="utf-8")
    assert 'ODKN_VERSION = "0.6.0"' in (fake_pkg / "src" / "odkn" / "domain" / "models.py").read_text(
        encoding="utf-8"
    )
