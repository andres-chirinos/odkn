# odkn-legacy-shim
"""Backward-compatible re-export shim for odkn.tlp."""

from .domain.tlp import (
    TLP_AMBER,
    TLP_AMBER_STRICT,
    TLP_CLEAR,
    TLP_GREEN,
    TLP_RED,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    is_restricted_tlp,
    is_tlp_prefixed,
    parse_tlp,
    tlp_rank,
)

__all__ = [
    "TLP_AMBER",
    "TLP_AMBER_STRICT",
    "TLP_CLEAR",
    "TLP_GREEN",
    "TLP_RED",
    "extract_bundle_tlp_ceiling",
    "extract_tlp_tags",
    "is_restricted_tlp",
    "is_tlp_prefixed",
    "parse_tlp",
    "tlp_rank",
]
