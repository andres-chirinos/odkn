# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.attestation`."""

from __future__ import annotations

from ._wiring import (
    ed25519_key_id,
    generate_manifest,
    load_node_trust_config,
    sign_artifact_ed25519,
    sign_bundle_layers,
    sign_concept_ed25519,
    sign_index_ed25519,
    sign_snapshot_ed25519,
    verify_bundle_fs,
)
from .domain.models import BundleVerifyResult
from .domain.okf_rules import (
    CONTROL_PLANE_MAX_BYTES,
    DEFAULT_SNAPSHOT_TTL_DAYS,
    IN_TOTO_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    ODKN_PREDICATE_TYPE,
    format_rfc3339_utc,
    sha256_hex,
)
from .domain.ports import VerifyOptions

__all__ = [
    "BundleVerifyResult",
    "CONTROL_PLANE_MAX_BYTES",
    "DEFAULT_SNAPSHOT_TTL_DAYS",
    "IN_TOTO_PAYLOAD_TYPE",
    "IN_TOTO_STATEMENT_TYPE",
    "ODKN_PREDICATE_TYPE",
    "VerifyOptions",
    "ed25519_key_id",
    "format_rfc3339_utc",
    "generate_manifest",
    "load_node_trust_config",
    "sha256_hex",
    "sign_artifact_ed25519",
    "sign_bundle_layers",
    "sign_concept_ed25519",
    "sign_index_ed25519",
    "sign_snapshot_ed25519",
    "verify_bundle_fs",
]
