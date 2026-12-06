"""Offline git HEAD probe with deterministic 64-hex bundle tree-hash fallback."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

_HEX_40_64_RE = re.compile(r"^[a-fA-F0-9]{40,64}$")


def compute_bundle_tree_hash(bundle_root: Path) -> str:
    """Compute deterministic 64-hex SHA-256 over regular non-symlink files excluding dot-prefixed entries."""
    root_resolved = bundle_root.resolve()
    entries: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and not os.path.islink(os.path.join(dirpath, d))
        )
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            p = Path(dirpath) / fname
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root_resolved).as_posix()
            h = hashlib.sha256()
            with p.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            entries.append((rel, h.hexdigest()))

    entries.sort(key=lambda pair: pair[0])
    tree_hasher = hashlib.sha256()
    for rel, digest in entries:
        tree_hasher.update(f"{rel}\0{digest}\n".encode())
    return tree_hasher.hexdigest()


def resolve_git_main_sha(bundle_root: str | Path) -> str:
    """Return HEAD SHA when bundle_root is a clean git checkout, else deterministic 64-hex tree hash."""
    root = Path(bundle_root)
    try:
        status_proc = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--", "."],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if status_proc.returncode == 0 and status_proc.stdout.strip() == "":
            head_proc = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            sha = head_proc.stdout.strip()
            if head_proc.returncode == 0 and _HEX_40_64_RE.match(sha):
                return sha
    except (OSError, subprocess.SubprocessError):
        pass
    return compute_bundle_tree_hash(root)


class GitSubprocessRevisionProbe:
    """Adapter implementing GitRevisionProbePort for a bundle directory."""

    def __init__(self, bundle_root: str | Path) -> None:
        self._root = Path(bundle_root)

    def probe_main_sha(self) -> str:
        return resolve_git_main_sha(self._root)
