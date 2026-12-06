"""Pure OKF v0.3 path, identifier, timestamp, DSSE PAE, and x-odkn vocabulary rules."""

from __future__ import annotations

import posixpath
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from .value_objects import BundleRelPath, ConceptId, Sha256Digest, Timestamp

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
ODKN_PREDICATE_TYPE = "https://odkn.org/attestation/v0.3"
DSSE_MEDIA_TYPE = "application/vnd.dsse.envelope.v1+json"
LOCALPUBKEY_PROVIDER_ID = "localpubkey"
PROVIDER_ENTRY_POINT_GROUP = "odkn.providers"

CONTROL_PLANE_MAX_BYTES = 4 << 20
DEPRECATED_ASSET_MAX_BYTES = 10 << 20
VERIFIED_ASSET_DEFAULT_MAX_BYTES = 10 << 20
DEFAULT_SNAPSHOT_TTL_DAYS = 30

RECOMMENDED_SKOS = {
    "skos:broader",
    "skos:narrower",
    "skos:related",
    "skos:exactMatch",
    "skos:closeMatch",
    "skos:broadMatch",
    "skos:narrowMatch",
    "skos:relatedMatch",
    "dct:spatial",
    "dct:conformsTo",
    "dcat:theme",
}
RECOMMENDED_PROV = {"prov:wasDerivedFrom", "prov:wasGeneratedBy", "prov:used"}
DEFAULT_TYPE_CATEGORY = {
    "concept": "generic",
    "reference": "generic",
    "policy": "generic",
    "glossary term": "generic",
    "taxonomy": "generic",
    "playbook": "generic",
    "dataset": "data",
    "data": "data",
    "table": "data",
    "bigquery table": "data",
    "bigquery dataset": "data",
    "data product": "data",
    "distribution": "data",
    "file": "data",
    "service": "service",
    "api": "service",
    "api endpoint": "service",
    "stream": "service",
    "topic": "service",
    "metric": "metric",
    "indicator": "metric",
    "attested computation": "computation",
    "pipeline": "computation",
    "transformation": "computation",
    "job": "computation",
}
DATA_CONTRACT_PREFIXES = (
    "odcs/",
    "tableschema/",
    "jsonschema/",
    "avro/",
    "parquet/",
    "iceberg-rest/",
    "dcat/",
    "ogc-wfs/",
    "ogc-wms/",
    "ogc-api/",
    "ckan/",
    "stac/",
    "openapi/",
)
SERVICE_CONTRACT_PREFIXES = (
    "openapi/",
    "asyncapi/",
    "graphql/",
    "protobuf/",
    "ogc-wfs/",
    "ogc-wms/",
    "ogc-api/",
    "ckan/",
    "stac/",
)

_XODKN_ASSET_SECTIONS = ("metadata", "contracts", "lineage", "relations", "distributions", "in_series")


def validate_concept_id(concept_id: str) -> None:
    """Validate an OKF concept identifier by delegating to ConceptId."""
    ConceptId(concept_id)


def resolve_bundle_path(concept_rel_path: str, p: str) -> str:
    """Resolve a bundle-local path relative to concept_rel_path without escaping bundle root."""
    return BundleRelPath.resolve(concept_rel_path, p).value


def parse_timestamp(val: Any) -> datetime | None:
    """Legacy wrapper returning UTC datetime on valid RFC 3339 inputs or None on empty/invalid values."""
    if val is None:
        return None
    if isinstance(val, str) and not val.strip():
        return None
    try:
        return Timestamp.parse(val, allow_naive_utc=False).dt
    except ValueError:
        return None


def format_rfc3339_utc(dt: datetime) -> str:
    """Format a datetime as canonical RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-character SHA-256 digest via Sha256Digest."""
    return Sha256Digest.from_bytes(data).value


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSE v1.0 Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return f"DSSEv1 {len(pt_bytes)} {payload_type} {len(payload)} ".encode() + payload


def is_reserved_nav_path(rel: str, *, allow_typed_subdir_index: bool = False) -> bool:
    """Return True if bundle-relative path is a reserved OKF navigation file (SPEC §3.1/§11.2)."""
    clean = posixpath.normpath(rel.lstrip("/"))
    if clean in ("index.md", "log.md", "README.md"):
        return True
    base = posixpath.basename(clean)
    if base == "log.md":
        return True
    if base == "index.md":
        return not allow_typed_subdir_index
    return False


def is_concept_frontmatter(frontmatter: Mapping[str, Any]) -> bool:
    """Return True if frontmatter declares a non-empty OKF concept `type` (SPEC §3.2)."""
    typ = frontmatter.get("type")
    return isinstance(typ, str) and bool(typ.strip())


def extract_xodkn_local_paths(
    concept_rel_path: str,
    frontmatter: Mapping[str, Any],
    *,
    include_superseded_by: bool = False,
) -> list[tuple[str, str]]:
    """Return deduplicated `(declared_path, resolved_rel_path)` pairs referenced by a concept."""
    pairs: list[tuple[str, str]] = []
    seen_resolved: set[str] = set()

    if include_superseded_by:
        sup = frontmatter.get("superseded_by")
        if isinstance(sup, str) and sup and not sup.startswith(("http://", "https://")):
            try:
                norm_sup = resolve_bundle_path(concept_rel_path, sup)
            except ValueError:
                pass
            else:
                seen_resolved.add(norm_sup)
                pairs.append((sup, norm_sup))

    xodkn = frontmatter.get("x-odkn")
    if not isinstance(xodkn, Mapping):
        return pairs

    for sec in _XODKN_ASSET_SECTIONS:
        raw_s = xodkn.get(sec)
        items = [raw_s] if isinstance(raw_s, Mapping) else (raw_s if isinstance(raw_s, list) else [])
        for it in items:
            if isinstance(it, Mapping) and isinstance(it.get("path"), str) and it["path"]:
                decl_p = it["path"]
                if decl_p.startswith(("http://", "https://")):
                    continue
                try:
                    norm_p = resolve_bundle_path(concept_rel_path, decl_p)
                except ValueError:
                    continue
                if norm_p not in seen_resolved:
                    seen_resolved.add(norm_p)
                    pairs.append((decl_p, norm_p))
    return pairs
