"""Portable bundle opener and .tar.gz packager for ODKN v0.3."""

from __future__ import annotations

import io
import posixpath
import tarfile
import zipfile
from pathlib import Path

from .attestation import generate_manifest
from .okf import BundleFS


def open_bundle(bundle_path: str | Path) -> BundleFS:
    """Open a bundle directory, .tar.gz/.tgz, or .zip into a confined BundleFS."""
    p = Path(bundle_path)
    if p.is_dir():
        return BundleFS(root_dir=p)
    if not p.is_file():
        raise FileNotFoundError(f"bundle path not found: {bundle_path}")

    lower = p.name.lower()
    mem: dict[str, bytes] = {}
    if lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(p, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                clean = posixpath.normpath(member.name.removeprefix("./").lstrip("/"))
                if clean in ("", ".", "..") or clean.startswith("../") or clean.startswith(".git/"):
                    continue
                f = tf.extractfile(member)
                if f is not None:
                    mem[clean] = f.read()
        return BundleFS(mem_files=mem)
    if lower.endswith(".zip"):
        with zipfile.ZipFile(p, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                clean = posixpath.normpath(info.filename.removeprefix("./").lstrip("/"))
                if clean in ("", ".", "..") or clean.startswith("../") or clean.startswith(".git/"):
                    continue
                mem[clean] = zf.read(info.filename)
        return BundleFS(mem_files=mem)
    raise ValueError(f"unsupported bundle format: {bundle_path}")


def pack_bundle_tar_gz(bundle_dir: str | Path, out_path: str | Path, manifest_bytes: bytes | None = None) -> Path:
    """Package a bundle directory into a portable .tar.gz preserving .odkn/ and excluding .git/."""
    root = Path(bundle_dir).resolve()
    bfs = BundleFS(root_dir=root)
    manifest = manifest_bytes if manifest_bytes is not None else generate_manifest(bfs)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    with tarfile.open(out, "w:gz") as tf:
        for rel in bfs.list_files():
            if rel == ".odkn/manifest.json":
                continue
            data = bfs.read_bytes(rel)
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))

        mi = tarfile.TarInfo(name=".odkn/manifest.json")
        mi.size = len(manifest)
        mi.mode = 0o644
        tf.addfile(mi, io.BytesIO(manifest))
    return out
