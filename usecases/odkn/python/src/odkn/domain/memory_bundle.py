"""Pure-stdlib in-memory and verified-overlay bundle implementations of ReadableBundlePort."""

from __future__ import annotations

import hashlib
import io
import posixpath
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from typing import Any

from .models import BoundedStream, BundleSizeLimitError
from .okf_rules import CONTROL_PLANE_MAX_BYTES
from .ports import ReadableBundlePort


def _clean_bundle_rel(rel_path: str) -> str:
    clean = posixpath.normpath(rel_path.lstrip("/"))
    if clean in ("", ".", "..") or clean.startswith("../"):
        raise FileNotFoundError(f"path escapes bundle root: {rel_path}")
    return clean


class MemoryBundle:
    """Immutable in-memory bundle mapping normalized POSIX relative paths to raw bytes."""

    def __init__(self, mem_files: Mapping[str, bytes], *, is_immutable: bool = True) -> None:
        self._mem: dict[str, bytes] = {}
        for k, v in mem_files.items():
            clean = posixpath.normpath(k.lstrip("/"))
            if clean not in ("", ".", "..") and not clean.startswith("../"):
                self._mem[clean] = bytes(v)
        self.is_immutable: bool = is_immutable

    def exists(self, rel_path: str) -> bool:
        try:
            clean = _clean_bundle_rel(rel_path)
        except FileNotFoundError:
            return False
        return clean in self._mem

    def list_files(self, prefix: str = "") -> list[str]:
        norm_prefix = posixpath.normpath(prefix).lstrip("/") if prefix else ""
        if norm_prefix == ".":
            norm_prefix = ""
        files = sorted(self._mem.keys())
        if not norm_prefix:
            return files
        return [f for f in files if f == norm_prefix or f.startswith(norm_prefix + "/")]

    def sha256_file(self, rel_path: str, chunk_size: int = 65536) -> str:
        clean = _clean_bundle_rel(rel_path)
        if clean not in self._mem:
            raise FileNotFoundError(clean)
        return hashlib.sha256(self._mem[clean]).hexdigest()

    def read_bytes(self, rel_path: str, *, max_bytes: int | None = None) -> bytes:
        clean = _clean_bundle_rel(rel_path)
        if clean not in self._mem:
            raise FileNotFoundError(clean)
        raw = self._mem[clean]
        if max_bytes is not None and len(raw) > max_bytes:
            raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes ({len(raw)} > {max_bytes})")
        return raw

    def read_verified_blob(self, rel_path: str, *, max_bytes: int = CONTROL_PLANE_MAX_BYTES) -> tuple[bytes, str]:
        raw = self.read_bytes(rel_path, max_bytes=max_bytes)
        return raw, hashlib.sha256(raw).hexdigest()

    def open_bounded_stream(
        self,
        rel_path: str,
        *,
        max_bytes: int,
        compute_full_sha256: bool = False,
    ) -> BoundedStream:
        clean = _clean_bundle_rel(rel_path)
        if clean not in self._mem:
            raise FileNotFoundError(clean)
        raw = self._mem[clean]
        total_size = len(raw)
        digest = hashlib.sha256(raw).hexdigest() if compute_full_sha256 else None
        if total_size > max_bytes:
            return BoundedStream(
                stream=io.BytesIO(raw[:max_bytes]),
                total_size=total_size,
                truncated=True,
                full_sha256=digest,
            )
        return BoundedStream(
            stream=io.BytesIO(raw),
            total_size=total_size,
            truncated=False,
            full_sha256=digest,
        )


class OverlayBundle:
    """Single-pass anti-TOCTOU overlay serving verified bytes from memory before delegating to fallback."""

    def __init__(
        self,
        verified_files: Mapping[str, bytes],
        fallback: ReadableBundlePort,
        *,
        rejected_paths: AbstractSet[str] = frozenset(),
    ) -> None:
        self._verified: dict[str, bytes] = {
            posixpath.normpath(k.lstrip("/")): bytes(v) for k, v in verified_files.items()
        }
        self._rejected: frozenset[str] = frozenset(posixpath.normpath(p.lstrip("/")) for p in rejected_paths)
        self._fallback: Any = fallback
        self.is_immutable: bool = bool(getattr(fallback, "is_immutable", False))

    @property
    def rejected_paths(self) -> frozenset[str]:
        return self._rejected

    def exists(self, rel_path: str) -> bool:
        try:
            clean = _clean_bundle_rel(rel_path)
        except FileNotFoundError:
            return False
        if clean in self._verified or clean in self._rejected:
            return True
        return bool(self._fallback.exists(clean))

    def list_files(self, prefix: str = "") -> list[str]:
        norm_prefix = posixpath.normpath(prefix).lstrip("/") if prefix else ""
        if norm_prefix == ".":
            norm_prefix = ""
        merged = sorted(set(self._fallback.list_files("")) | set(self._verified.keys()) | set(self._rejected))
        if not norm_prefix:
            return merged
        return [f for f in merged if f == norm_prefix or f.startswith(norm_prefix + "/")]

    def sha256_file(self, rel_path: str, chunk_size: int = 65536) -> str:
        clean = _clean_bundle_rel(rel_path)
        if clean in self._verified:
            return hashlib.sha256(self._verified[clean]).hexdigest()
        return str(self._fallback.sha256_file(clean, chunk_size=chunk_size))

    def read_bytes(self, rel_path: str, *, max_bytes: int | None = None) -> bytes:
        clean = _clean_bundle_rel(rel_path)
        if clean in self._rejected:
            raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes (rejected in verification pass)")
        if clean in self._verified:
            raw = self._verified[clean]
            if max_bytes is not None and len(raw) > max_bytes:
                raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes ({len(raw)} > {max_bytes})")
            return raw
        return bytes(self._fallback.read_bytes(clean, max_bytes=max_bytes))

    def read_verified_blob(self, rel_path: str, *, max_bytes: int = CONTROL_PLANE_MAX_BYTES) -> tuple[bytes, str]:
        clean = _clean_bundle_rel(rel_path)
        if clean in self._rejected:
            raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes (rejected in verification pass)")
        if clean in self._verified:
            raw = self._verified[clean]
            if len(raw) > max_bytes:
                raise BundleSizeLimitError(f"bundle file {clean!r} exceeds max_bytes ({len(raw)} > {max_bytes})")
            return raw, hashlib.sha256(raw).hexdigest()
        res: tuple[bytes, str] = self._fallback.read_verified_blob(clean, max_bytes=max_bytes)
        return res

    def open_bounded_stream(
        self,
        rel_path: str,
        *,
        max_bytes: int,
        compute_full_sha256: bool = False,
    ) -> BoundedStream:
        clean = _clean_bundle_rel(rel_path)
        if clean in self._verified:
            raw = self._verified[clean]
            total = len(raw)
            digest = hashlib.sha256(raw).hexdigest() if compute_full_sha256 else None
            if total > max_bytes:
                return BoundedStream(
                    stream=io.BytesIO(raw[:max_bytes]),
                    total_size=total,
                    truncated=True,
                    full_sha256=digest,
                )
            return BoundedStream(
                stream=io.BytesIO(raw),
                total_size=total,
                truncated=False,
                full_sha256=digest,
            )
        res: BoundedStream = self._fallback.open_bounded_stream(
            clean,
            max_bytes=max_bytes,
            compute_full_sha256=compute_full_sha256,
        )
        return res
