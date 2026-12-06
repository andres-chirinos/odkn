# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.packager`."""

from __future__ import annotations

from ._wiring import pack_bundle_tar_gz
from .adapters.fs_bundle import DEFAULT_MAX_FILES, DEFAULT_MAX_TOTAL_BYTES, open_bundle

__all__ = [
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "open_bundle",
    "pack_bundle_tar_gz",
]
