# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.verifier`."""

from __future__ import annotations

from ._wiring import BundleVerifier
from .domain.drift_rules import (
    DRIFT_HEARTBEAT_MAX_BYTES,
    DRIFT_MAX_BYTES,
    DRIFT_PROFILE_MAX_BYTES,
    DRIFT_SUMMARY_MAX_CHARS,
)
from .domain.trust_policy import passes_descriptor_min_trust, passes_min_trust

__all__ = [
    "BundleVerifier",
    "DRIFT_HEARTBEAT_MAX_BYTES",
    "DRIFT_MAX_BYTES",
    "DRIFT_PROFILE_MAX_BYTES",
    "DRIFT_SUMMARY_MAX_CHARS",
    "passes_descriptor_min_trust",
    "passes_min_trust",
]
