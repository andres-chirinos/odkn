#!/usr/bin/env python3
"""Confined git-worktree manager for concurrent multi-agent execution under .worktrees/."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

ALLOWED_BRANCH_RE = re.compile(r"^(rfc|feat|fix|docs|chore)/[a-z0-9](?:[a-z0-9._-]{0,79}[a-z0-9])?$")
SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")


def validate_agent_branch_name(branch: str) -> str:
    """Validate `<rfc|feat|fix|docs|chore>/<slug>` naming with zero nested slashes or traversal."""
    clean = branch.strip()
    if (
        not ALLOWED_BRANCH_RE.fullmatch(clean)
        or ".." in clean
        or clean.endswith(".lock")
        or "/." in clean
    ):
        raise ValueError(
            f"Invalid branch {branch!r}; expected <rfc|feat|fix|docs|chore>/<lowercase-slug> without nested '/' or '..'"
        )
    return clean


def branch_to_worktree_slug(branch: str) -> str:
    """Bijectively map validated `<prefix>/<slug>` to `<prefix>--<slug>` directory name."""
    validated = validate_agent_branch_name(branch)
    prefix, leaf = validated.split("/", 1)
    return f"{prefix}--{leaf}"


def resolve_confined_worktree_path(repo_root: Path, slug_or_branch: str) -> Path:
    """Resolve worktree path strictly inside non-symlink `<repo_root>/.worktrees/`."""
    raw_wt_dir = repo_root / ".worktrees"
    if os.path.islink(raw_wt_dir):
        raise ValueError(f"Refusing symlinked .worktrees directory: {raw_wt_dir}")
    resolved_root = repo_root.resolve()
    worktrees_dir = resolved_root / ".worktrees"

    if "/" in slug_or_branch:
        slug = branch_to_worktree_slug(slug_or_branch)
    else:
        slug = slug_or_branch.strip()
        if not SAFE_SLUG_RE.fullmatch(slug) or ".." in slug or slug.endswith(".lock"):
            raise ValueError(f"Unsafe worktree slug {slug_or_branch!r}")

    raw_candidate = worktrees_dir / slug
    if os.path.islink(raw_candidate):
        raise ValueError(f"Refusing symlinked worktree target: {raw_candidate}")
    candidate = raw_candidate.resolve()
    if candidate.parent != worktrees_dir:
        raise ValueError(f"Worktree path {candidate} escapes {worktrees_dir}")
    return candidate


def _validate_base_ref(repo_root: Path, base_ref: str | None) -> str:
    if base_ref is None:
        for default_candidate in ("origin/main", "main", "HEAD"):
            chk = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{default_candidate}^{{commit}}"],
                capture_output=True,
                check=False,
            )
            if chk.returncode == 0:
                return default_candidate
        raise ValueError("Neither 'origin/main' nor 'main' resolves to a valid commit")

    clean = base_ref.strip()
    if not clean or clean.startswith("-") or ".." in clean:
        raise ValueError(f"Unsafe --base ref {base_ref!r}")
    chk = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{clean}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    if chk.returncode != 0:
        raise ValueError(f"--base ref {clean!r} does not resolve to an existing commit")
    return clean


def _parse_porcelain_worktrees(output: str) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            if cur:
                entries.append(cur)
                cur = {}
            continue
        key, _, val = line.partition(" ")
        if key == "branch" and val.startswith("refs/heads/"):
            val = val.removeprefix("refs/heads/")
        cur[key] = val
    if cur:
        entries.append(cur)
    return entries


def _discover_repo_and_common_git(start_dir: Path | None = None) -> tuple[Path, Path]:
    cwd = start_dir or Path(__file__).resolve().parent
    common_proc = subprocess.run(
        ["git", "-C", str(cwd), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        capture_output=True,
        text=True,
        check=True,
    )
    common_git = Path(common_proc.stdout.strip()).resolve()
    wt_proc = subprocess.run(
        ["git", "-C", str(cwd), "worktree", "list", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    )
    rows = _parse_porcelain_worktrees(wt_proc.stdout)
    if not rows or "worktree" not in rows[0]:
        raise ValueError("Unable to determine primary repository worktree root")
    return Path(rows[0]["worktree"]).resolve(), common_git


@contextlib.contextmanager
def _worktree_lock(common_git: Path) -> Iterator[None]:
    lock_file = common_git / "odkn-worktree.lock"
    with lock_file.open("a+b") as fh:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _ensure_git_info_exclude(common_git: Path) -> None:
    exclude_path = common_git / "info" / "exclude"
    exclude_path.parent.mkdir(parents=True, exist_ok=True)
    existing = exclude_path.read_text(encoding="utf-8") if exclude_path.is_file() else ""
    if "/.worktrees/" not in existing.splitlines():
        prefix = "" if (not existing or existing.endswith("\n")) else "\n"
        exclude_path.write_text(f"{existing}{prefix}/.worktrees/\n", encoding="utf-8")


def _cmd_create(
    repo_root: Path,
    common_git: Path,
    branch: str,
    base_ref: str | None,
    *,
    reuse_existing: bool,
) -> int:
    clean_branch = validate_agent_branch_name(branch)
    wt_path = resolve_confined_worktree_path(repo_root, clean_branch)

    with _worktree_lock(common_git):
        _ensure_git_info_exclude(common_git)
        wt_path.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(wt_path):
            sys.stderr.write(f"error: worktree path already exists: {wt_path}\n")
            return 1

        local_exists = (
            subprocess.run(
                ["git", "-C", str(repo_root), "show-ref", "--verify", "--quiet", f"refs/heads/{clean_branch}"],
                check=False,
            ).returncode
            == 0
        )
        remote_exists = (
            subprocess.run(
                ["git", "-C", str(repo_root), "show-ref", "--verify", "--quiet", f"refs/remotes/origin/{clean_branch}"],
                check=False,
            ).returncode
            == 0
        )

        if (local_exists or remote_exists) and not reuse_existing:
            sys.stderr.write(
                f"error: branch {clean_branch!r} already exists; pass --reuse-existing to attach it.\n"
            )
            return 1

        if local_exists:
            resolved_base = "(existing local branch)"
            cmd = ["git", "-C", str(repo_root), "worktree", "add", str(wt_path), clean_branch]
        elif remote_exists:
            resolved_base = f"origin/{clean_branch}"
            cmd = [
                "git",
                "-C",
                str(repo_root),
                "worktree",
                "add",
                "--track",
                "-b",
                clean_branch,
                str(wt_path),
                resolved_base,
            ]
        else:
            resolved_base = _validate_base_ref(repo_root, base_ref)
            cmd = ["git", "-C", str(repo_root), "worktree", "add", "-b", clean_branch, str(wt_path), resolved_base]

        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            sys.stderr.write(res.stderr or res.stdout)
            return res.returncode

    venv_py = repo_root / "usecases" / "odkn" / "python" / ".venv" / "bin" / "python"
    py_bin = shlex.quote(str(venv_py)) if venv_py.is_file() else "python3"
    wt_py_dir = shlex.quote(str(wt_path / "usecases" / "odkn" / "python"))
    print(
        json.dumps(
            {
                "branch": clean_branch,
                "worktree_path": str(wt_path),
                "base_ref": resolved_base,
                "pytest_cmd": f"cd {wt_py_dir} && PYTHONPATH=src {py_bin} -m pytest -v",
            },
            indent=2,
        )
    )
    return 0


def _cmd_list(repo_root: Path, as_json: bool) -> int:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "worktree", "list", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    )
    rows = _parse_porcelain_worktrees(proc.stdout)
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    for r in rows:
        bname = r.get("branch", "(detached)")
        print(f"{bname:40s}  {r.get('HEAD', '')[:8]}  {r.get('worktree', '')}")
    return 0


def _cmd_remove(repo_root: Path, common_git: Path, target: str, force: bool) -> int:
    wt_path = resolve_confined_worktree_path(repo_root, target)
    with _worktree_lock(common_git):
        if "/" in target:
            expected_branch = validate_agent_branch_name(target)
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
            )
            matched = [r for r in _parse_porcelain_worktrees(proc.stdout) if r.get("worktree") == str(wt_path)]
            if matched and matched[0].get("branch") != expected_branch:
                sys.stderr.write(
                    f"error: worktree {wt_path} is on branch {matched[0].get('branch')!r}, not {expected_branch!r}\n"
                )
                return 1

        cmd = ["git", "-C", str(repo_root), "worktree", "remove"]
        if force:
            cmd.append("--force")
        cmd.append(str(wt_path))
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            sys.stderr.write(res.stderr or res.stdout)
            return res.returncode
        subprocess.run(["git", "-C", str(repo_root), "worktree", "prune"], check=False)

    print(f"Removed worktree {wt_path}")
    return 0


def main(argv: list[str] | None = None, *, start_dir: Path | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create, list, or remove isolated .worktrees/<slug> checkouts for parallel agents."
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_create = sub.add_parser("create", help="Create an isolated agent worktree under .worktrees/")
    p_create.add_argument("branch", help="Topic branch name (<rfc|feat|fix|docs|chore>/<slug>)")
    p_create.add_argument("--base", default=None, help="Base ref (defaults to origin/main, fallback main)")
    p_create.add_argument("--reuse-existing", action="store_true", help="Attach an already-existing branch")

    p_list = sub.add_parser("list", help="List active repository worktrees")
    p_list.add_argument("--json", action="store_true", help="Emit JSON array")

    p_rm = sub.add_parser("remove", help="Remove a clean worktree under .worktrees/ and prune")
    p_rm.add_argument("target", help="Branch name or worktree slug")
    p_rm.add_argument("--force", action="store_true", help="Force removal even if worktree has uncommitted changes")

    args = parser.parse_args(argv)
    try:
        repo_root, common_git = _discover_repo_and_common_git(start_dir)
        if args.action == "create":
            return _cmd_create(repo_root, common_git, args.branch, args.base, reuse_existing=args.reuse_existing)
        if args.action == "list":
            return _cmd_list(repo_root, args.json)
        return _cmd_remove(repo_root, common_git, args.target, args.force)
    except (ValueError, subprocess.CalledProcessError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
