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
