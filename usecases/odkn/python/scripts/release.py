#!/usr/bin/env python3
"""Deterministic release manager & wheel/sdist auditor for ODKN (`odkn-py-v*` & `odkn-spec-v*`)."""

from __future__ import annotations

import argparse
import email.parser
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
PYTHON_PKG_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PYTHON_PKG_ROOT.parents[2]


def validate_semver(version: str) -> str:
    clean = version.strip().removeprefix("v")
    if not SEMVER_RE.fullmatch(clean):
        raise ValueError(f"Invalid SemVer {version!r}; expected X.Y.Z (e.g. 0.5.0)")
    return clean


def bump_python_version_files(pkg_root: Path, new_version: str) -> None:
    """Update pyproject.toml version and domain/models.py ODKN_VERSION atomically."""
    ver = validate_semver(new_version)
    pyproj_path = pkg_root / "pyproject.toml"
    models_path = pkg_root / "src" / "odkn" / "domain" / "models.py"

    pyproj_text = pyproj_path.read_text(encoding="utf-8")
    updated_pyproj, n1 = re.subn(
        r'(?m)^version\s*=\s*"[^"]+"$',
        f'version = "{ver}"',
        pyproj_text,
        count=1,
    )
    if n1 != 1:
        raise ValueError(f"Could not locate single version field in {pyproj_path}")

    models_text = models_path.read_text(encoding="utf-8")
    updated_models, n2 = re.subn(
        r'(?m)^ODKN_VERSION\s*=\s*"[^"]+"$',
        f'ODKN_VERSION = "{ver}"',
        models_text,
        count=1,
    )
    if n2 != 1:
        raise ValueError(f"Could not locate ODKN_VERSION in {models_path}")

    pyproj_path.write_text(updated_pyproj, encoding="utf-8")
    models_path.write_text(updated_models, encoding="utf-8")


def audit_built_distributions(dist_dir: Path, expected_version: str) -> dict[str, str]:
    """Inspect built .whl and .tar.gz archives to enforce PEP 561, bundled schemas, and zero leakage."""
    wheels = sorted(dist_dir.glob("odkn-*.whl"))
    sdists = sorted(dist_dir.glob("odkn-*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError(f"Expected exactly 1 wheel and 1 sdist in {dist_dir}, got wheels={wheels}, sdists={sdists}")

    whl_path = wheels[0]
    sdist_path = sdists[0]

    with zipfile.ZipFile(whl_path, "r") as zf:
        names = set(zf.namelist())
        if "odkn/py.typed" not in names:
            raise ValueError(f"Wheel {whl_path.name} missing PEP 561 marker odkn/py.typed")
        schema_entries = [n for n in names if n.startswith("odkn/_schemas/") and n.endswith(".schema.json")]
        if len(schema_entries) != 11:
            raise ValueError(f"Wheel {whl_path.name} expected 11 bundled JSON schemas, found {len(schema_entries)}")
        leaked = [n for n in names if n.startswith(("tests/", "scripts/", ".venv/", ".worktrees/"))]
        if leaked:
            raise ValueError(f"Wheel {whl_path.name} leaked non-package files: {leaked[:5]}")
        meta_files = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(meta_files) != 1:
            raise ValueError(f"Wheel {whl_path.name} missing .dist-info/METADATA")
        meta_text = zf.read(meta_files[0]).decode("utf-8")
        parsed_meta = email.parser.HeaderParser().parsestr(meta_text)
        if parsed_meta.get("Name") != "odkn":
            raise ValueError(f"Wheel METADATA Name mismatch: {parsed_meta.get('Name')!r}")
        if parsed_meta.get("Version") != expected_version:
            raise ValueError(f"Wheel METADATA Version {parsed_meta.get('Version')!r} != {expected_version!r}")
        if parsed_meta.get("Description-Content-Type") != "text/markdown":
            raise ValueError("Wheel METADATA missing Description-Content-Type: text/markdown")
        if not parsed_meta.get_payload().strip():
            raise ValueError("Wheel METADATA missing rendered README payload")

    with tarfile.open(sdist_path, "r:gz") as tf:
        sdist_names = tf.getnames()
        bad_sdist = [
            n
            for n in sdist_names
            if any(seg in n.split("/") for seg in ("tests", ".venv", ".worktrees", ".pytest_cache", ".hypothesis"))
        ]
        if bad_sdist:
            raise ValueError(f"sdist {sdist_path.name} leaked excluded paths: {bad_sdist[:5]}")
        if not any(n.endswith("/src/odkn/py.typed") for n in sdist_names):
            raise ValueError(f"sdist {sdist_path.name} missing src/odkn/py.typed")

    return {"wheel": str(whl_path), "sdist": str(sdist_path), "version": expected_version}


def _cmd_prepare(pkg_root: Path, version: str) -> int:
    ver = validate_semver(version)
    bump_python_version_files(pkg_root, ver)
    gen_script = pkg_root / "scripts" / "generate_reference.py"
    res = subprocess.run(
        [sys.executable, str(gen_script)],
        cwd=str(pkg_root),
        env={**os.environ, "PYTHONPATH": str(pkg_root / "src")},
        check=False,
    )
    if res.returncode != 0:
        return res.returncode
    print(
        json.dumps(
            {
                "prepared_version": ver,
                "updated_files": [
                    "usecases/odkn/python/pyproject.toml",
                    "usecases/odkn/python/src/odkn/domain/models.py",
                    "usecases/odkn/python/API_REFERENCE.md",
                ],
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify_dist(pkg_root: Path, dist_dir: Path | None, no_isolation: bool) -> int:
    pyproj = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
    expected_ver = str(pyproj["project"]["version"])

    def _build_and_audit(out_dir: Path) -> dict[str, str]:
        build_cmd = [sys.executable, "-m", "build", "--outdir", str(out_dir)]
        if no_isolation:
            build_cmd.append("--no-isolation")
        build_cmd.append(str(pkg_root))
        res = subprocess.run(build_cmd, check=False)
        if res.returncode != 0:
            raise RuntimeError("python -m build failed")
        summary = audit_built_distributions(out_dir, expected_ver)
        return summary

    if dist_dir is not None:
        dist_dir.mkdir(parents=True, exist_ok=True)
        for old in [*dist_dir.glob("odkn-*.whl"), *dist_dir.glob("odkn-*.tar.gz")]:
            old.unlink()
        summary = _build_and_audit(dist_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="odkn-dist-") as tmp:
            summary = _build_and_audit(Path(tmp))

    print(json.dumps(summary, indent=2))
    return 0


def _cmd_tag(repo_root: Path, pkg_root: Path, target: str, version: str | None, push: bool, remote: str) -> int:
    pyproj = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_ver = str(pyproj["project"]["version"])
    eff_ver = validate_semver(version) if version else pkg_ver

    if target == "py" and eff_ver != pkg_ver:
        raise ValueError(
            f"Requested tag version {eff_ver} != pyproject.toml version {pkg_ver}; run `release.py prepare` first"
        )

    status = subprocess.check_output(["git", "-C", str(repo_root), "status", "--porcelain"], text=True).strip()
    if status:
        raise ValueError("Refusing to create release tag on dirty working tree")

    branch = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"], text=True
    ).strip()
    if branch != "main":
        raise ValueError(f"Release tags must be created on 'main' (currently on {branch!r})")

    subprocess.run(["git", "-C", str(repo_root), "fetch", "--no-tags", remote, "main"], check=True)
    head_sha = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
    remote_sha = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "FETCH_HEAD"], text=True
    ).strip()
    if head_sha != remote_sha:
        raise ValueError(f"Local main ({head_sha[:8]}) != {remote}/main ({remote_sha[:8]}); pull/push first")

    tag_name = f"odkn-{target}-v{eff_ver}"
    msg = (
        f"release(odkn-py): v{eff_ver} Python SDK, CLI, and offline MCP server"
        if target == "py"
        else f"release(odkn-spec): v{eff_ver} normative ODKN profile and conformance suite"
    )
    subprocess.run(["git", "-C", str(repo_root), "tag", "-a", tag_name, "-m", msg], check=True)
    if push:
        subprocess.run(["git", "-C", str(repo_root), "push", remote, f"refs/tags/{tag_name}"], check=True)
    print(json.dumps({"tag": tag_name, "commit": head_sha, "pushed": push}, indent=2))
    return 0


def main(argv: list[str] | None = None, *, pkg_root: Path = PYTHON_PKG_ROOT, repo_root: Path = REPO_ROOT) -> int:
    parser = argparse.ArgumentParser(description="Prepare, verify, or tag ODKN releases.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_prep = sub.add_parser("prepare", help="Bump ODKN Python SDK version and regenerate API_REFERENCE.md")
    p_prep.add_argument("--version", required=True, help="New SemVer X.Y.Z")

    p_ver = sub.add_parser("verify-dist", help="Build wheel + sdist and audit PEP 561, schemas, and METADATA")
    p_ver.add_argument("--dist-dir", type=Path, default=None, help="Optional output directory for built artifacts")
    p_ver.add_argument("--no-isolation", action="store_true", help="Pass --no-isolation to python -m build")

    p_tag = sub.add_parser("tag", help="Create (and optionally push) an annotated release tag on clean main")
    p_tag.add_argument("--target", choices=("py", "spec"), required=True, help="Artifact stream (py or spec)")
    p_tag.add_argument("--version", default=None, help="SemVer X.Y.Z (defaults to pyproject.toml version)")
    p_tag.add_argument("--push", action="store_true", help="Push annotated tag to remote")
    p_tag.add_argument("--remote", default="origin", help="Git remote name or URL (default: origin)")

    args = parser.parse_args(argv)
    try:
        if args.action == "prepare":
            return _cmd_prepare(pkg_root, args.version)
        if args.action == "verify-dist":
            return _cmd_verify_dist(pkg_root, args.dist_dir, args.no_isolation)
        return _cmd_tag(repo_root, pkg_root, args.target, args.version, args.push, args.remote)
    except (ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
