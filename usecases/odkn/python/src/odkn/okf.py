# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.okf`."""

from __future__ import annotations

from ._wiring import walk_concepts, walk_navigation_files
from .adapters.fs_bundle import BundleFS
from .adapters.yaml_parser import parse_document
from .domain.models import ConceptEntry, OKFDocument
from .domain.okf_rules import (
    is_concept_frontmatter,
    is_reserved_nav_path,
    parse_timestamp,
    resolve_bundle_path,
    validate_concept_id,
)

__all__ = [
    "BundleFS",
    "ConceptEntry",
    "OKFDocument",
    "is_concept_frontmatter",
    "is_reserved_nav_path",
    "parse_document",
    "parse_timestamp",
    "resolve_bundle_path",
    "validate_concept_id",
    "walk_concepts",
    "walk_navigation_files",
]
