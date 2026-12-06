# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.validator`."""

from __future__ import annotations

from ._wiring import validate_bundle_dir, validate_bundle_fs
from .domain.models import ValidationOptions
from .domain.okf_rules import (
    DATA_CONTRACT_PREFIXES,
    DEFAULT_TYPE_CATEGORY,
    RECOMMENDED_PROV,
    RECOMMENDED_SKOS,
    SERVICE_CONTRACT_PREFIXES,
)
from .domain.security import (
    CARD_DIGITS_RE,
    DISALLOWED_CURIE_SCHEMES,
    EMAIL_PII_RE,
    FORBIDDEN_CLI_KEYS,
    FORBIDDEN_CLI_SHELL_RE,
    HTML_COMMENT_RE,
    OCI_DIGEST_RE,
    REDISTRIBUTABLE_SPDX,
    SENSITIVE_COLS,
    scan_ipi,
    scan_pii,
)

__all__ = [
    "CARD_DIGITS_RE",
    "DATA_CONTRACT_PREFIXES",
    "DEFAULT_TYPE_CATEGORY",
    "DISALLOWED_CURIE_SCHEMES",
    "EMAIL_PII_RE",
    "FORBIDDEN_CLI_KEYS",
    "FORBIDDEN_CLI_SHELL_RE",
    "HTML_COMMENT_RE",
    "OCI_DIGEST_RE",
    "RECOMMENDED_PROV",
    "RECOMMENDED_SKOS",
    "REDISTRIBUTABLE_SPDX",
    "SENSITIVE_COLS",
    "SERVICE_CONTRACT_PREFIXES",
    "ValidationOptions",
    "scan_ipi",
    "scan_pii",
    "validate_bundle_dir",
    "validate_bundle_fs",
]
