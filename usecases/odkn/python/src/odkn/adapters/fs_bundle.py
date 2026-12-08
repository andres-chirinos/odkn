"""Root-confined filesystem bundle adapter, atomic writer, and archive opener/packager."""

from __future__ import annotations

import errno
import hashlib
import io
import os
import posixpath
import secrets
import shutil
import stat
import tarfile
import tempfile
import zipfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import IO

from ..domain.memory_bundle import MemoryBundle
from ..domain.models import BoundedStream, BundleSizeLimitError
from ..domain.okf_rules import (
    CONTROL_PLANE_MAX_BYTES,
    DEPRECATED_ASSET_MAX_BYTES,
    VERIFIED_ASSET_DEFAULT_MAX_BYTES,
)

DEFAULT_MAX_TOTAL_BYTES = 50 << 20
DEFAULT_MAX_FILES = 2000
_READ_CHUNK_SIZE = 65536


def _assert_no_symlink_escape(root: Path, rel_path: str) -> Path:
    root_resolved = root.resolve()
    parts = [p for p in posixpath.normpath(rel_path.lstrip("/")).split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"unsafe relative path: {rel_path!r}")
    cur = root_resolved
    for part in parts[:-1]:
        cur = cur / part
        if cur.exists() or cur.is_symlink():
            if cur.is_symlink():
                raise ValueError(f"symlink directory rejected: {cur}")
            cur.resolve().relative_to(root_resolved)
    target = cur / parts[-1]
    if target.is_symlink():
        raise ValueError(f"symlink target rejected: {target}")
    return target


def write_host_file_atomic(target_path: str | Path, content: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text to a host path (e.g. trust_providers.yaml) with fsync and mode."""
    target = Path(target_path)
    if target.is_symlink():
        raise ValueError(f"symlink target rejected: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".odkn-tmp-", dir=str(target.parent))
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class AtomicFileSystemWriter:
    """Root-confined atomic bundle writer implementing AtomicBundleWriterPort."""

    def __init__(self, root_dir: str | Path) -> None:
        p = Path(root_dir)
        if not p.is_dir():
            raise ValueError(f"atomic bundle writer requires an existing directory: {root_dir}")
        self._root = p.resolve()

    def write_text_atomic(self, rel_path: str, content: str, *, mode: int = 0o644) -> None:
        self.write_bytes_atomic(rel_path, content.encode("utf-8"), mode=mode)

    def write_bytes_atomic(self, rel_path: str, data: bytes, *, mode: int = 0o644) -> None:
        target = _assert_no_symlink_escape(self._root, rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.parent.resolve().relative_to(self._root)
        fd, tmp_name = tempfile.mkstemp(prefix=".odkn-tmp-", dir=str(target.parent))
        try:
            if os.name == "posix":
                os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


class BundleFS:
    """Read-only, root-confined bundle view over a directory or in-memory map."""

    def __init__(self, root_dir: str | Path | None = None, mem_files: Mapping[str, bytes] | None = None) -> None:
        self._root = Path(root_dir).resolve() if root_dir is not None else None
        self._mem_bundle = MemoryBundle(mem_files) if mem_files is not None else None
        self.is_immutable: bool = self._mem_bundle is not None

    def _safe_path(self, rel_path: str) -> Path:
        assert self._root is not None
        clean = posixpath.normpath(rel_path.lstrip("/"))
        if clean in ("", ".", "..") or clean.startswith("../"):
            raise FileNotFoundError(f"path escapes bundle root: {rel_path}")
        candidate = self._root / clean
        try:
            resolved = candidate.resolve(strict=True)
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            raise FileNotFoundError(f"bundle file not found: {rel_path}") from exc
        try:
            resolved.relative_to(self._root)
        except ValueError as exc:
            raise FileNotFoundError(f"symlink escapes bundle root: {rel_path}") from exc
        return resolved

    def _open_regular_fd(self, rel_path: str) -> tuple[int, os.stat_result, str]:
        clean = posixpath.normpath(rel_path.lstrip("/"))
        target = self._safe_path(clean)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR, errno.EISDIR):
                raise FileNotFoundError(f"bundle file unavailable or symlink rejected: {clean}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FileNotFoundError(f"non-regular bundle file rejected: {clean}")
            lstat_res = target.stat(follow_symlinks=False)
            if not os.path.samestat(st, lstat_res):
                raise FileNotFoundError(f"concurrent path swap rejected: {clean}")
        except BaseException:
            os.close(fd)
            raise
        return fd, st, clean

    def exists(self, rel_path: str) -> bool:
        if self._mem_bundle is not None:
            return self._mem_bundle.exists(rel_path)
        try:
            target = self._safe_path(rel_path)
            return target.is_file() and not target.is_symlink()
        except (FileNotFoundError, OSError):
            return False

    def list_files(self, prefix: str = "") -> list[str]:
        if self._mem_bundle is not None:
            return self._mem_bundle.list_files(prefix)
        norm_prefix = posixpath.normpath(prefix).lstrip("/") if prefix else ""
        if norm_prefix == ".":
            norm_prefix = ""
        assert self._root is not None
        files: list[str] = []
        for p in self._root.rglob("*"):
            if not p.is_file():
                continue
            try:
                p.resolve().relative_to(self._root)
            except (ValueError, OSError):
                continue
            rel = p.relative_to(self._root).as_posix()
            if rel.startswith(".git/") or "/.git/" in rel:
                continue
            files.append(rel)
        files.sort()
        if not norm_prefix:
            return files
        return [f for f in files if f == norm_prefix or f.startswith(norm_prefix + "/")]

    def read_bytes(self, rel_path: str, *, max_bytes: int | None = None) -> bytes:
        if self._mem_bundle is not None:
            return self._mem_bundle.read_bytes(rel_path, max_bytes=max_bytes)
        fd, st, clean = self._open_regular_fd(rel_path)
        if max_bytes is not None and st.st_size > max_bytes:
            os.close(fd)
            raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes ({st.st_size} > {max_bytes})")
        chunks: list[bytes] = []
        total = 0
        with os.fdopen(fd, "rb") as fh:
            while True:
                to_read = _READ_CHUNK_SIZE if max_bytes is None else min(_READ_CHUNK_SIZE, max_bytes - total + 1)
                chunk = fh.read(max(1, to_read))
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes ({total} > {max_bytes})")
                chunks.append(chunk)
        return b"".join(chunks)

    def read_verified_blob(self, rel_path: str, *, max_bytes: int = CONTROL_PLANE_MAX_BYTES) -> tuple[bytes, str]:
        if self._mem_bundle is not None:
            return self._mem_bundle.read_verified_blob(rel_path, max_bytes=max_bytes)
        raw = self.read_bytes(rel_path, max_bytes=max_bytes)
        return raw, hashlib.sha256(raw).hexdigest()

    def sha256_file(self, rel_path: str, chunk_size: int = _READ_CHUNK_SIZE) -> str:
        if self._mem_bundle is not None:
            return self._mem_bundle.sha256_file(rel_path, chunk_size=chunk_size)
        fd, _st, _clean = self._open_regular_fd(rel_path)
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def open_bounded_stream(
        self,
        rel_path: str,
        *,
        max_bytes: int,
        compute_full_sha256: bool = False,
    ) -> BoundedStream:
        if self._mem_bundle is not None:
            return self._mem_bundle.open_bounded_stream(
                rel_path,
                max_bytes=max_bytes,
                compute_full_sha256=compute_full_sha256,
            )
        fd, st, _clean = self._open_regular_fd(rel_path)
        chunks: list[bytes] = []
        bytes_read = 0
        truncated = False
        hasher = hashlib.sha256() if compute_full_sha256 else None
        extra_bytes = 0
        with os.fdopen(fd, "rb") as fh:
            while True:
                remaining = max_bytes - bytes_read
                if remaining <= 0:
                    if hasher is not None:
                        while True:
                            tail = fh.read(_READ_CHUNK_SIZE)
                            if not tail:
                                break
                            truncated = True
                            extra_bytes += len(tail)
                            hasher.update(tail)
                    elif fh.read(1):
                        truncated = True
                    break
                chunk = fh.read(min(_READ_CHUNK_SIZE, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                if hasher is not None:
                    hasher.update(chunk)
                bytes_read += len(chunk)
        total_size = max(st.st_size, bytes_read + extra_bytes + (1 if truncated and extra_bytes == 0 else 0))
        return BoundedStream(
            stream=io.BytesIO(b"".join(chunks)),
            total_size=total_size,
            truncated=truncated,
            full_sha256=hasher.hexdigest() if hasher is not None else None,
        )


def _read_bounded_archive_member(stream: IO[bytes], remaining: int, name: str) -> bytes:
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
                    data = _read_bounded_archive_member(f, max_total_bytes - total_bytes, clean)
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
                    data = _read_bounded_archive_member(fh, max_total_bytes - total_bytes, clean)
                total_bytes += len(data)
                mem[clean] = data
        return BundleFS(mem_files=mem)

    raise ValueError(f"unsupported bundle format: {bundle_path}")


def pack_archive_tar_gz(
    bundle_dir: str | Path,
    out_path: str | Path,
    *,
    manifest_bytes: bytes | None = None,
    manifest_builder: Callable[[BundleFS], bytes],
) -> Path:
    """Stream a bundle directory into a portable .tar.gz preserving .odkn/ and excluding .git/."""
    root = Path(bundle_dir).resolve()
    bfs = BundleFS(root_dir=root)
    manifest = manifest_bytes if manifest_bytes is not None else manifest_builder(bfs)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    with tarfile.open(out, "w:gz") as tf:
        for rel in bfs.list_files():
            if rel == ".odkn/manifest.json":
                continue
            fd, st, _clean = bfs._open_regular_fd(rel)
            with os.fdopen(fd, "rb") as fh:
                ti = tarfile.TarInfo(name=rel)
                ti.size = st.st_size
                ti.mode = 0o644
                tf.addfile(ti, fh)

        mi = tarfile.TarInfo(name=".odkn/manifest.json")
        mi.size = len(manifest)
        mi.mode = 0o644
        tf.addfile(mi, io.BytesIO(manifest))
    return out


@contextmanager
def stage_and_replace_export_dir(
    output_dir: str | Path,
    forbidden_roots: Sequence[Path] = (),
) -> Iterator[AtomicFileSystemWriter]:
    """Stage catalog files in a sibling temp dir and two-phase swap into output_dir with rollback."""
    out = Path(output_dir)
    if out.is_symlink():
        raise ValueError(f"output_dir must not be a symlink: {output_dir!r}")
    resolved_out = out.resolve()
    if resolved_out == resolved_out.parent:
        raise ValueError(f"output_dir must not resolve to filesystem root: {resolved_out}")
    if out.exists() and not out.is_dir():
        raise ValueError(f"output_dir exists and is not a directory: {output_dir!r}")

    for raw_root in forbidden_roots:
        res_root = Path(raw_root).resolve()
        if resolved_out == res_root:
            raise ValueError(f"output_dir {resolved_out} must not equal input bundle path {res_root}")
        if res_root in resolved_out.parents:
            raise ValueError(f"output_dir {resolved_out} must not be nested inside input bundle {res_root}")
        if resolved_out in res_root.parents:
            raise ValueError(f"output_dir {resolved_out} must not be an ancestor of input bundle {res_root}")

    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(8)
    stage_dir = Path(tempfile.mkdtemp(prefix=f".odkn-catalog-stage-{token}-", dir=str(resolved_out.parent)))
    try:
        yield AtomicFileSystemWriter(stage_dir)
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    if resolved_out.is_symlink():
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise ValueError(f"output_dir became a symlink during staging: {resolved_out}")

    if resolved_out.exists():
        old_dir = resolved_out.parent / f".odkn-catalog-old-{token}"
        os.replace(resolved_out, old_dir)
        try:
            os.replace(stage_dir, resolved_out)
        except OSError:
            os.replace(old_dir, resolved_out)
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise
        shutil.rmtree(old_dir)
    else:
        try:
            os.replace(stage_dir, resolved_out)
        except OSError:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise


__all__ = [
    "AtomicFileSystemWriter",
    "BundleFS",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEPRECATED_ASSET_MAX_BYTES",
    "VERIFIED_ASSET_DEFAULT_MAX_BYTES",
    "open_bundle",
    "pack_archive_tar_gz",
    "stage_and_replace_export_dir",
    "write_host_file_atomic",
]
