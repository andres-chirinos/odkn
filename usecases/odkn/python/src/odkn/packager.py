"""Portable bundle opener (bounded against zip-bombs) and .tar.gz packager for ODKN v0.3."""

from __future__ import annotations

import io
import posixpath
import tarfile
import zipfile
from pathlib import Path
from typing import IO

from .attestation import generate_manifest
from .okf import BundleFS

DEFAULT_MAX_TOTAL_BYTES = 50 << 20
DEFAULT_MAX_FILES = 2000
_READ_CHUNK_SIZE = 65536


def _read_bounded(stream: IO[bytes], remaining: int, name: str) -> bytes:
    buf = bytearray()
    while True:
        chunk = stream.read(min(_READ_CHUNK_SIZE, remaining + 1))
        if not chunk:
            break
        buf.extend(chunk)
        remaining -= len(chunk)
        if remaining < 0:
            raise ValueError(f"bundle exceeds max decompressed size while reading {name!r}")
    return bytes(buf)


def open_bundle(
    bundle_path: str | Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> BundleFS:
    """Open a bundle directory, .tar.gz/.tgz, or .zip into a confined BundleFS."""
    p = Path(bundle_path)
    if p.is_dir():
        return BundleFS(root_dir=p)
    if not p.is_file():
        raise FileNotFoundError(f"bundle path not found: {bundle_path}")

    lower = p.name.lower()
    mem: dict[str, bytes] = {}
    total_bytes = 0
    file_count = 0

    if lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(p, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                clean = posixpath.normpath(member.name.removeprefix("./").lstrip("/"))
                if clean in ("", ".", "..") or clean.startswith("../") or clean.startswith(".git/"):
                    continue
                file_count += 1
                if file_count > max_files:
                    raise ValueError(f"bundle exceeds max_files limit ({max_files})")
                f = tf.extractfile(member)
                if f is not None:
                    data = _read_bounded(f, max_total_bytes - total_bytes, clean)
                    total_bytes += len(data)
                    mem[clean] = data
        return BundleFS(mem_files=mem)

    if lower.endswith(".zip"):
        with zipfile.ZipFile(p, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                clean = posixpath.normpath(info.filename.removeprefix("./").lstrip("/"))
                if clean in ("", ".", "..") or clean.startswith("../") or clean.startswith(".git/"):
                    continue
                file_count += 1
                if file_count > max_files:
                    raise ValueError(f"bundle exceeds max_files limit ({max_files})")
                with zf.open(info, "r") as fh:
                    data = _read_bounded(fh, max_total_bytes - total_bytes, clean)
                total_bytes += len(data)
                mem[clean] = data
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
