# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.client`."""

from __future__ import annotations

from .entrypoints.client import ODKNClient

__all__ = ["ODKNClient"]
