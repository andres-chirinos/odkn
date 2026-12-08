"""Pure stdlib static catalog projection, Markdown link scrubbing, packing, and discovery formatters."""

from __future__ import annotations

import csv
import io
import json
import posixpath
import re
from collections.abc import Collection, Mapping, Sequence
from datetime import date, datetime
from typing import Any
from urllib.parse import unquote

from .crosswalk_rules import is_formula_cell
from .models import CATALOG_FORMAT_VERSION, SCHEMA_VERSION, SEVERITY_ERROR, CatalogExportError, Finding
from .okf_rules import resolve_bundle_path, sha256_hex
from .tlp import TLP_AMBER, TLP_CLEAR, tlp_rank

BUNDLE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_NON_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([^\s`~]*).*$")
_INLINE_MD_LINK_RE = re.compile(
    r"(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\)"
)
_REF_MD_DEF_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*<?([^\s>]+)>?(?:\s+.*)?$")
_REF_MD_USE_RE = re.compile(r"(!?)\[([^\]]+)\]\[([^\]]*)\]")
_HTML_ANCHOR_RE = re.compile(
    r"<a\b[^>]*\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
_HTML_IMG_RE = re.compile(
    r"<img\b[^>]*\bsrc\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>",
    re.IGNORECASE,
)
_HTML_ALT_RE = re.compile(r'\balt\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', re.IGNORECASE)
_TOC_LIST_ITEM_RE = re.compile(r"^\s*[-*+]\s+")
_EXTERNAL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+[eE][+-]?[0-9]+|[0-9]+\.[0-9]*[eE][+-]?[0-9]+)$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")

DEFAULT_PACK_TARGET_BYTES = 524_288
DEFAULT_PACK_MAX_BYTES = 8_388_608
DEFAULT_DISCOVERY_SEGMENT_BYTES = 12_582_912

ACCESS_RIGHTS_URIS: dict[str, str] = {
    "PUBLIC": "http://publications.europa.eu/resource/authority/access-right/PUBLIC",
    "RESTRICTED": "http://publications.europa.eu/resource/authority/access-right/RESTRICTED",
    "NON_PUBLIC": "http://publications.europa.eu/resource/authority/access-right/NON_PUBLIC",
}

DCAT_JSONLD_CONTEXT: dict[str, str] = {
    "dcat": "http://www.w3.org/ns/dcat#",
    "dct": "http://purl.org/dc/terms/",
    "prov": "http://www.w3.org/ns/prov#",
}

BUNDLE_SUMMARIES_SCHEMA: tuple[dict[str, Any], ...] = (
    {"name": "bundle_slug", "type": "utf8", "nullable": False},
    {"name": "bundle_id", "type": "utf8", "nullable": False},
    {"name": "title", "type": "utf8", "nullable": False},
    {"name": "description", "type": "utf8", "nullable": False},
    {"name": "okf_version", "type": "utf8", "nullable": False},
    {"name": "did", "type": "utf8", "nullable": True},
    {"name": "base_uri", "type": "utf8", "nullable": True},
    {"name": "exported_tlp_ceiling", "type": "utf8", "nullable": False},
    {"name": "min_trust_applied", "type": "utf8", "nullable": False},
    {"name": "concept_count", "type": "int64", "nullable": False},
    {"name": "variable_count", "type": "int64", "nullable": False},
    {"name": "edge_count", "type": "int64", "nullable": False},
    {"name": "snapshot_valid_end", "type": "utf8", "nullable": True},
    {"name": "last_drift_run_at", "type": "utf8", "nullable": True},
    {"name": "git_main_sha", "type": "utf8", "nullable": True},
)

CATALOG_NODES_SCHEMA: tuple[dict[str, Any], ...] = (
    {"name": "node_key", "type": "utf8", "nullable": False},
    {"name": "bundle_slug", "type": "utf8", "nullable": False},
    {"name": "concept_id", "type": "utf8", "nullable": False},
    {"name": "rel_path", "type": "utf8", "nullable": False},
    {"name": "title", "type": "utf8", "nullable": False},
    {"name": "summary", "type": "utf8", "nullable": False},
    {"name": "okf_type", "type": "utf8", "nullable": False},
    {"name": "odkn_category", "type": "utf8", "nullable": False},
    {"name": "status", "type": "utf8", "nullable": False},
    {"name": "effective_tlp", "type": "utf8", "nullable": False},
    {"name": "access_rights", "type": "utf8", "nullable": False},
    {"name": "access_tier_hint", "type": "utf8", "nullable": True},
    {"name": "access_kinds_pipe", "type": "utf8", "nullable": False},
    {"name": "auth_schemes_pipe", "type": "utf8", "nullable": False},
    {"name": "has_odrl_policy", "type": "bool", "nullable": False},
    {"name": "allow_external_llm_context", "type": "bool", "nullable": False},
    {"name": "trust_tier", "type": "utf8", "nullable": False},
    {"name": "crypto_tier", "type": "utf8", "nullable": False},
    {"name": "crypto_verified", "type": "bool", "nullable": False},
    {"name": "origin_verified", "type": "bool", "nullable": False},
    {"name": "primary_signer_role", "type": "utf8", "nullable": True},
    {"name": "primary_signer_subject", "type": "utf8", "nullable": True},
    {"name": "is_stale", "type": "bool", "nullable": False},
    {"name": "drift_status", "type": "utf8", "nullable": False},
    {"name": "primary_media_type", "type": "utf8", "nullable": True},
    {"name": "temporal_start", "type": "utf8", "nullable": True},
    {"name": "temporal_end", "type": "utf8", "nullable": True},
    {"name": "periodicity", "type": "utf8", "nullable": True},
    {"name": "bbox_west", "type": "float64", "nullable": True},
    {"name": "bbox_south", "type": "float64", "nullable": True},
    {"name": "bbox_east", "type": "float64", "nullable": True},
    {"name": "bbox_north", "type": "float64", "nullable": True},
    {"name": "tags_pipe", "type": "utf8", "nullable": False},
    {"name": "doc_pack", "type": "utf8", "nullable": False},
    {"name": "preview_pack", "type": "utf8", "nullable": True},
)

CATALOG_EDGES_SCHEMA: tuple[dict[str, Any], ...] = (
    {"name": "edge_id", "type": "utf8", "nullable": False},
    {"name": "bundle_slug", "type": "utf8", "nullable": False},
    {"name": "source_node_key", "type": "utf8", "nullable": False},
    {"name": "edge_kind", "type": "utf8", "nullable": False},
    {"name": "predicate", "type": "utf8", "nullable": False},
    {"name": "target_kind", "type": "utf8", "nullable": False},
    {"name": "target_node_key", "type": "utf8", "nullable": True},
    {"name": "target_iri", "type": "utf8", "nullable": True},
    {"name": "target_label", "type": "utf8", "nullable": True},
)

CATALOG_VARIABLES_SCHEMA: tuple[dict[str, Any], ...] = (
    {"name": "variable_row_key", "type": "utf8", "nullable": False},
    {"name": "bundle_slug", "type": "utf8", "nullable": False},
    {"name": "owner_node_key", "type": "utf8", "nullable": False},
    {"name": "owner_concept_id", "type": "utf8", "nullable": False},
    {"name": "contract_path", "type": "utf8", "nullable": False},
    {"name": "contract_standard", "type": "utf8", "nullable": False},
    {"name": "resource_name", "type": "utf8", "nullable": False},
    {"name": "field_name", "type": "utf8", "nullable": False},
    {"name": "field_type", "type": "utf8", "nullable": False},
    {"name": "required", "type": "bool", "nullable": False},
    {"name": "title", "type": "utf8", "nullable": False},
    {"name": "description", "type": "utf8", "nullable": False},
    {"name": "variable_node_key", "type": "utf8", "nullable": True},
    {"name": "classification_node_key", "type": "utf8", "nullable": True},
    {"name": "effective_tlp", "type": "utf8", "nullable": False},
)

TABLE_SCHEMAS: dict[str, list[dict[str, Any]]] = {
    "bundle_summaries": [dict(c) for c in BUNDLE_SUMMARIES_SCHEMA],
    "catalog_nodes": [dict(c) for c in CATALOG_NODES_SCHEMA],
    "catalog_edges": [dict(c) for c in CATALOG_EDGES_SCHEMA],
    "catalog_variables": [dict(c) for c in CATALOG_VARIABLES_SCHEMA],
}

_RESTRICTED_DIST_ALLOWED_KEYS = frozenset({"title", "format", "media_type", "license", "description"})
_CLI_SANDBOX_REDACTED_KEYS = frozenset({"argv_template", "binary_id", "container_image_digest"})


def canonical_json_dumps(obj: Any) -> str:
    """Serialize JSON deterministically with sorted keys and UTF-8 preservation."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def normalize_yaml_value(val: Any) -> Any:
    """Recursively normalize YAML-parsed values (dates, datetimes, mappings, lists) into JSON-safe values."""
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, Mapping):
        return {str(k): normalize_yaml_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [normalize_yaml_value(v) for v in val]
    if isinstance(val, (str, int, float, bool)) or val is None:
        return val
    return str(val)


def validate_bundle_slug(slug: str) -> str:
    """Validate an explicit or derived bundle slug against `^[a-z0-9][a-z0-9_-]{0,62}$`."""
    if not isinstance(slug, str) or not BUNDLE_SLUG_RE.fullmatch(slug):
        raise ValueError(f"invalid bundle_slug {slug!r}; expected ^[a-z0-9][a-z0-9_-]{{0,62}}$")
    return slug


def _slugify_candidate(raw: str) -> str:
    cleaned = _NON_SLUG_RE.sub("-", raw.strip().lower()).strip("-_")
    if not cleaned:
        return ""
    if not cleaned[0].isalnum():
        cleaned = cleaned.lstrip("-_")
    return cleaned[:63]


def derive_bundle_slug(root_frontmatter: Mapping[str, Any] | None, source_hint: str) -> str:
    """Derive a deterministic bundle_slug from root x-odkn.did, x-odkn.base_uri, or source_hint."""
    xodkn = root_frontmatter.get("x-odkn") if isinstance(root_frontmatter, Mapping) else None
    if isinstance(xodkn, Mapping):
        did = xodkn.get("did")
        if isinstance(did, str) and did.strip():
            last_seg = did.strip().rsplit(":", 1)[-1]
            cand = _slugify_candidate(last_seg)
            if cand and BUNDLE_SLUG_RE.fullmatch(cand):
                return cand
        base_uri = xodkn.get("base_uri")
        if isinstance(base_uri, str) and base_uri.strip():
            stripped = base_uri.strip().rstrip("/")
            parts = [p for p in stripped.split("/") if p]
            if parts:
                cand = _slugify_candidate(parts[-1])
                if cand and BUNDLE_SLUG_RE.fullmatch(cand):
                    return cand

    hint = source_hint.strip().rstrip("/\\")
    if hint:
        base = posixpath.basename(hint.replace("\\", "/"))
        for ext in (".tar.gz", ".tgz", ".zip"):
            if base.lower().endswith(ext):
                base = base[: -len(ext)]
                break
        cand = _slugify_candidate(base)
        if cand and BUNDLE_SLUG_RE.fullmatch(cand):
            return cand

    raise ValueError(
        "cannot derive bundle_slug for unnamed bundle; provide explicit --bundle-slug or set x-odkn.did / x-odkn.base_uri"
    )


def extract_summary(frontmatter: Mapping[str, Any] | None, body: str, max_chars: int = 280) -> str:
    """Derive plain-text summary (<= max_chars) from frontmatter description or first body paragraph."""
    desc = frontmatter.get("description") if isinstance(frontmatter, Mapping) else None
    if isinstance(desc, str) and desc.strip():
        text = " ".join(desc.split())
    else:
        para_lines: list[str] = []
        in_fence = False
        fence_char = ""
        fence_len = 0
        for line in body.splitlines():
            m_fence = _FENCE_OPEN_RE.match(line)
            if not in_fence and m_fence:
                in_fence = True
                fence_char = m_fence.group(1)[0]
                fence_len = len(m_fence.group(1))
                continue
            if in_fence:
                stripped_l = line.strip()
                if stripped_l.startswith(fence_char * fence_len) and stripped_l.strip(fence_char) == "":
                    in_fence = False
                continue
            s = line.strip()
            if not s:
                if para_lines:
                    break
                continue
            if s.startswith("#") or s.startswith("---") or s.startswith("***"):
                if para_lines:
                    break
                continue
            para_lines.append(s)
        raw_para = " ".join(para_lines)
        raw_para = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", raw_para)
        raw_para = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", raw_para)
        raw_para = re.sub(r"[`*_~]+", "", raw_para)
        text = " ".join(raw_para.split())

    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3].rstrip() + "..."


def extract_fenced_code_blocks(body: str) -> list[dict[str, Any]]:
    """Extract language-tagged fenced code blocks into deterministic `{lang, ordinal, code}` dicts."""
    blocks: list[dict[str, Any]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    current_lang = ""
    buf: list[str] = []

    for line in body.splitlines():
        if not in_fence:
            m = _FENCE_OPEN_RE.match(line)
            if m:
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                current_lang = m.group(2).strip().lower()
                buf = []
        else:
            stripped = line.strip()
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char) == "":
                if current_lang:
                    blocks.append(
                        {
                            "lang": current_lang,
                            "ordinal": len(blocks),
                            "code": "\n".join(buf),
                        }
                    )
                in_fence = False
                current_lang = ""
                buf = []
            else:
                buf.append(line)
    return blocks


def extract_vendor_extensions(frontmatter: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return normalized top-level `x-*` frontmatter keys excluding `x-odkn`."""
    if not isinstance(frontmatter, Mapping):
        return {}
    out: dict[str, Any] = {}
    for k in sorted(frontmatter.keys(), key=str):
        ks = str(k)
        if ks.startswith("x-") and ks != "x-odkn":
            out[ks] = normalize_yaml_value(frontmatter[k])
    return out


def derive_access_rights(
    effective_tlp: str,
    access_tier_hint: str | None,
    access_kinds: Collection[str] = (),
) -> str:
    """Map effective TLP + Dataspace tier + access_kinds to EU DCAT-AP 3 access_rights token."""
    tier = (access_tier_hint or "").strip() or None
    if tier in ("L2", "L3") or tlp_rank(effective_tlp) >= tlp_rank(TLP_AMBER):
        return "NON_PUBLIC"
    if (
        effective_tlp == str(TLP_CLEAR)
        and tier in (None, "L0")
        and "server-sql" not in access_kinds
        and "cli-sandbox" not in access_kinds
    ):
        return "PUBLIC"
    return "RESTRICTED"


def derive_dataspace_facets(
    access_descriptor: Mapping[str, Any] | None,
    governance_hint: Mapping[str, Any] | None,
) -> tuple[str | None, str, str, bool]:
    """Extract `(access_tier_hint, access_kinds_pipe, auth_schemes_pipe, has_odrl_policy)` from Layer 2/3."""
    access_kinds: set[str] = set()
    if isinstance(access_descriptor, Mapping):
        resources = access_descriptor.get("resources")
        if isinstance(resources, list):
            for res in resources:
                if isinstance(res, Mapping):
                    kind = res.get("access_kind")
                    if isinstance(kind, str) and kind.strip():
                        access_kinds.add(kind.strip())

    tier: str | None = None
    auth_schemes: set[str] = set()
    has_odrl = False
    if isinstance(governance_hint, Mapping):
        raw_tier = governance_hint.get("access_tier_hint")
        if isinstance(raw_tier, str) and raw_tier.strip():
            tier = raw_tier.strip()
        enf = governance_hint.get("enforcement")
        if isinstance(enf, Mapping):
            raw_schemes = enf.get("auth_schemes")
            if isinstance(raw_schemes, list):
                for s in raw_schemes:
                    if isinstance(s, str):
                        tok = s.strip()
                        if tok and tok != "none":
                            auth_schemes.add(tok)
        odrl = governance_hint.get("odrl_policy_ref")
        if isinstance(odrl, Mapping) and isinstance(odrl.get("path"), str) and bool(odrl["path"].strip()):
            has_odrl = True

    return (
        tier,
        "|".join(sorted(access_kinds)),
        "|".join(sorted(auth_schemes)),
        has_odrl,
    )


def sanitize_doc_layers(
    access_descriptor: Mapping[str, Any] | None,
    governance_hint: Mapping[str, Any] | None,
    distributions: Sequence[Mapping[str, Any]],
    *,
    is_restricted_tier: bool,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[dict[str, Any]]]:
    """Allowlist-sanitize Layer 2/3 descriptors and distributions (zero PII beacons; L2/L3 redaction)."""
    sanitized_gov: dict[str, Any] | None = None
    if isinstance(governance_hint, Mapping):
        raw_guard = governance_hint.get("client_guardrails")
        allow_llm = (
            bool(raw_guard.get("allow_external_llm_context", False))
            if isinstance(raw_guard, Mapping)
            else False
        )
        raw_enf = governance_hint.get("enforcement")
        sanitized_enf: dict[str, Any] | None = None
        if isinstance(raw_enf, Mapping):
            sanitized_enf = {
                "pdp_uri": str(raw_enf.get("pdp_uri") or ""),
                "auth_schemes": [str(s) for s in (raw_enf.get("auth_schemes") or []) if isinstance(s, str)],
                "challenge_contract": str(raw_enf.get("challenge_contract") or ""),
            }
        raw_odrl = governance_hint.get("odrl_policy_ref")
        has_odrl = isinstance(raw_odrl, Mapping) and bool(str(raw_odrl.get("path") or "").strip())
        odrl_sha = (
            str(raw_odrl.get("sha256")).lower()
            if has_odrl and isinstance(raw_odrl, Mapping) and isinstance(raw_odrl.get("sha256"), str)
            else None
        )
        sanitized_gov = {
            "schema_version": str(governance_hint.get("schema_version") or SCHEMA_VERSION),
            "concept_id": str(governance_hint.get("concept_id") or ""),
            "authoritative": False,
            "access_tier_hint": str(governance_hint.get("access_tier_hint") or "L0"),
            "client_guardrails": {"allow_external_llm_context": allow_llm},
            "enforcement": sanitized_enf,
            "has_odrl_policy": has_odrl,
            "odrl_policy_sha256": odrl_sha,
        }

    sanitized_acc: dict[str, Any] | None = None
    if isinstance(access_descriptor, Mapping):
        raw_res = access_descriptor.get("resources")
        clean_resources: list[dict[str, Any]] = []
        if isinstance(raw_res, list):
            for res in raw_res:
                if not isinstance(res, Mapping):
                    continue
                res_dict = normalize_yaml_value(res)
                if is_restricted_tier and res_dict.get("access_kind") == "cli-sandbox":
                    res_dict = {k: v for k, v in res_dict.items() if k not in _CLI_SANDBOX_REDACTED_KEYS}
                clean_resources.append(res_dict)
        sanitized_acc = {
            "schema_version": str(access_descriptor.get("schema_version") or SCHEMA_VERSION),
            "concept_id": str(access_descriptor.get("concept_id") or ""),
            "resources": clean_resources,
        }

    clean_dists: list[dict[str, Any]] = []
    for dist in distributions:
        norm_d = normalize_yaml_value(dist)
        if is_restricted_tier:
            norm_d = {k: v for k, v in norm_d.items() if k in _RESTRICTED_DIST_ALLOWED_KEYS}
        clean_dists.append(norm_d)

    return sanitized_acc, sanitized_gov, clean_dists


def _classify_link_target(
    href: str,
    base_rel_path: str,
    admitted_md_paths: Collection[str],
    tlp_omitted_paths: Collection[str],
    trust_omitted_paths: Collection[str],
) -> tuple[str, str | None]:
    """Classify href as ('external'|'admitted'|'tlp_omitted'|'trust_omitted', resolved_rel_path)."""
    clean_href = href.strip()
    if not clean_href or clean_href.startswith("#"):
        return "external", None
    if _EXTERNAL_SCHEME_RE.match(clean_href):
        return "external", None
    path_only = clean_href.split("#", 1)[0].split("?", 1)[0].strip()
    if not path_only:
        return "external", None
    try:
        resolved = resolve_bundle_path(base_rel_path, unquote(path_only))
    except ValueError:
        return "external", None

    if resolved in tlp_omitted_paths:
        return "tlp_omitted", resolved
    if resolved in trust_omitted_paths:
        return "trust_omitted", resolved
    if resolved in admitted_md_paths:
        return "admitted", resolved
    return "external", resolved


def _raise_upward_link_error(base_rel_path: str, target_rel: str) -> None:
    finding = Finding(
        code="ODKN-E011",
        subcode="TLP_UPWARD_REFERENCE",
        severity=SEVERITY_ERROR,
        path=base_rel_path,
        message=f"markdown link from {base_rel_path!r} targets restricted path {target_rel!r}",
    )
    raise CatalogExportError(finding.message, (finding,))


def scrub_or_check_markdown_links(
    body: str,
    base_rel_path: str,
    admitted_md_paths: Collection[str],
    tlp_omitted_paths: Collection[str],
    trust_omitted_paths: Collection[str],
    *,
    strip_toc_list_items: bool = False,
) -> tuple[str, list[tuple[str, str]]]:
    """Scrub Markdown links outside fenced code blocks; return `(scrubbed_body, admitted_local_links)`."""
    lines = body.splitlines(keepends=True)

    # First pass: locate fenced regions and reference-style link definitions outside fences.
    in_fence = False
    fence_char = ""
    fence_len = 0
    is_fenced_line: list[bool] = []
    ref_defs: dict[str, tuple[str, str | None]] = {}
    ref_def_lines: dict[int, tuple[str, str, str | None]] = {}

    for idx, line in enumerate(lines):
        if not in_fence:
            m_f = _FENCE_OPEN_RE.match(line)
            if m_f:
                in_fence = True
                fence_char = m_f.group(1)[0]
                fence_len = len(m_f.group(1))
                is_fenced_line.append(True)
                continue
            is_fenced_line.append(False)
            m_def = _REF_MD_DEF_RE.match(line)
            if m_def:
                ref_key = m_def.group(1).strip().lower()
                href = m_def.group(2).strip()
                cls, resolved = _classify_link_target(
                    href, base_rel_path, admitted_md_paths, tlp_omitted_paths, trust_omitted_paths
                )
                ref_defs[ref_key] = (cls, resolved)
                ref_def_lines[idx] = (ref_key, cls, resolved)
        else:
            is_fenced_line.append(True)
            stripped = line.strip()
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char) == "":
                in_fence = False

    # Fail closed on reference definitions targeting > max_tlp unless stripping TOC items.
    for _idx, (_ref_key, cls, resolved) in ref_def_lines.items():
        if cls == "tlp_omitted" and not strip_toc_list_items:
            _raise_upward_link_error(base_rel_path, resolved or "")

    admitted_links: list[tuple[str, str]] = []
    out_lines: list[str] = []

    for idx, line in enumerate(lines):
        if is_fenced_line[idx]:
            out_lines.append(line)
            continue

        if idx in ref_def_lines:
            _rk, cls, _res = ref_def_lines[idx]
            if cls in ("trust_omitted", "tlp_omitted"):
                continue
            out_lines.append(line)
            continue

        is_toc_item = strip_toc_list_items and bool(_TOC_LIST_ITEM_RE.match(line))
        drop_toc_line = False

        def _handle_inline(m: re.Match[str]) -> str:
            nonlocal drop_toc_line
            _bang, label, href = m.group(1), m.group(2), m.group(3)
            cls, resolved = _classify_link_target(
                href, base_rel_path, admitted_md_paths, tlp_omitted_paths, trust_omitted_paths
            )
            if cls == "tlp_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                _raise_upward_link_error(base_rel_path, resolved or href)
            if cls == "trust_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                return label
            if cls == "admitted" and resolved is not None:
                admitted_links.append((resolved, label))
            return m.group(0)

        new_line = _INLINE_MD_LINK_RE.sub(_handle_inline, line)
        if drop_toc_line:
            continue

        def _handle_ref_use(m: re.Match[str]) -> str:
            nonlocal drop_toc_line
            _bang, label, ref_id = m.group(1), m.group(2), m.group(3)
            key = (ref_id or label).strip().lower()
            if key not in ref_defs:
                return m.group(0)
            cls, resolved = ref_defs[key]
            if cls == "tlp_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                _raise_upward_link_error(base_rel_path, resolved or key)
            if cls == "trust_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                return label
            if cls == "admitted" and resolved is not None:
                admitted_links.append((resolved, label))
            return m.group(0)

        new_line = _REF_MD_USE_RE.sub(_handle_ref_use, new_line)
        if drop_toc_line:
            continue

        def _handle_html_anchor(m: re.Match[str]) -> str:
            nonlocal drop_toc_line
            href = m.group(1) or m.group(2) or m.group(3) or ""
            label = m.group(4)
            cls, resolved = _classify_link_target(
                href, base_rel_path, admitted_md_paths, tlp_omitted_paths, trust_omitted_paths
            )
            if cls == "tlp_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                _raise_upward_link_error(base_rel_path, resolved or href)
            if cls == "trust_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                return label
            if cls == "admitted" and resolved is not None:
                admitted_links.append((resolved, label))
            return m.group(0)

        new_line = _HTML_ANCHOR_RE.sub(_handle_html_anchor, new_line)
        if drop_toc_line:
            continue

        def _handle_html_img(m: re.Match[str]) -> str:
            nonlocal drop_toc_line
            src = m.group(1) or m.group(2) or m.group(3) or ""
            cls, resolved = _classify_link_target(
                src, base_rel_path, admitted_md_paths, tlp_omitted_paths, trust_omitted_paths
            )
            if cls == "tlp_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                _raise_upward_link_error(base_rel_path, resolved or src)
            if cls == "trust_omitted":
                if is_toc_item:
                    drop_toc_line = True
                    return ""
                m_alt = _HTML_ALT_RE.search(m.group(0))
                return (m_alt.group(1) or m_alt.group(2) or "") if m_alt else ""
            return m.group(0)

        new_line = _HTML_IMG_RE.sub(_handle_html_img, new_line)
        if drop_toc_line:
            continue

        out_lines.append(new_line)

    return "".join(out_lines), admitted_links


def build_edge_id(
    source_node_key: str,
    edge_kind: str,
    predicate: str,
    target_node_key: str | None,
    target_iri: str | None,
) -> str:
    """Compute collision-free 24-hex SHA-256 primary key for a catalog_edges row."""
    target = target_node_key or target_iri or ""
    payload = f"{source_node_key}\0{edge_kind}\0{predicate}\0{target}".encode()
    return sha256_hex(payload)[:24]


def build_variable_row_key(
    bundle_slug: str,
    owner_concept_id: str,
    contract_path: str,
    resource_name: str,
    field_name: str,
) -> str:
    """Compute collision-free 24-hex SHA-256 primary key for a catalog_variables row."""
    payload = f"{bundle_slug}\0{owner_concept_id}\0{contract_path}\0{resource_name}\0{field_name}".encode()
    return sha256_hex(payload)[:24]


def pack_items_by_size(
    items_by_key: Mapping[str, dict[str, Any]],
    bundle_slug: str,
    pack_kind: str,
    *,
    target_bytes: int = DEFAULT_PACK_TARGET_BYTES,
    max_bytes: int = DEFAULT_PACK_MAX_BYTES,
) -> tuple[list[tuple[str, bytes, dict[str, Any]]], dict[str, str]]:
    """Pack sorted items sequentially into size-bounded bundle packs (`<= max_bytes`)."""
    if not items_by_key:
        return [], {}

    sorted_keys = sorted(items_by_key.keys())
    packs: list[tuple[str, bytes, dict[str, Any]]] = []
    key_to_pack: dict[str, str] = {}
    current_items: dict[str, dict[str, Any]] = {}

    def _serialize_pack(chunk: dict[str, dict[str, Any]]) -> bytes:
        envelope = {
            "pack_kind": pack_kind,
            "bundle_slug": bundle_slug,
            "items": chunk,
        }
        return (canonical_json_dumps(envelope) + "\n").encode("utf-8")

    def _flush() -> None:
        nonlocal current_items
        if not current_items:
            return
        idx = len(packs)
        rel_path = f"packs/{pack_kind}-{bundle_slug}-{idx:03d}.json"
        raw = _serialize_pack(current_items)
        meta = {
            "path": rel_path,
            "bundle_slug": bundle_slug,
            "sha256": sha256_hex(raw),
            "bytes": len(raw),
            "count": len(current_items),
        }
        for k in current_items:
            key_to_pack[k] = rel_path
        packs.append((rel_path, raw, meta))
        current_items = {}

    for key in sorted_keys:
        item = items_by_key[key]
        single_raw = _serialize_pack({key: item})
        if len(single_raw) > max_bytes:
            raise CatalogExportError(
                f"single {pack_kind} item {key!r} ({len(single_raw)} bytes) exceeds max pack cap ({max_bytes} bytes)"
            )
        if not current_items:
            current_items[key] = item
            continue
        candidate = dict(current_items)
        candidate[key] = item
        cand_size = len(_serialize_pack(candidate))
        if cand_size > target_bytes or cand_size > max_bytes:
            _flush()
            current_items[key] = item
        else:
            current_items = candidate

    _flush()
    return packs, key_to_pack


def serialize_ndjson_rows(rows: Sequence[Mapping[str, Any]]) -> bytes:
    """Serialize rows into UTF-8 LF-terminated NDJSON with sorted keys."""
    if not rows:
        return b""
    lines = [canonical_json_dumps(r) for r in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


def serialize_csv_rows(
    rows: Sequence[Mapping[str, Any]],
    schema_cols: Sequence[Mapping[str, Any]],
) -> bytes:
    """Serialize rows to UTF-8 LF CSV, applying `is_formula_cell` strictly to `utf8` columns."""
    buf = io.StringIO()
    col_names = [str(c["name"]) for c in schema_cols]
    col_types = {str(c["name"]): str(c["type"]) for c in schema_cols}
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(col_names)
    for row in rows:
        out_row: list[str] = []
        for col in col_names:
            val = row.get(col)
            if val is None:
                out_row.append("")
                continue
            ctype = col_types[col]
            if ctype == "bool":
                out_row.append("true" if val else "false")
            elif ctype in ("int64", "float64"):
                out_row.append(str(val))
            else:
                sval = str(val)
                if is_formula_cell(sval):
                    sval = "'" + sval
                out_row.append(sval)
        writer.writerow(out_row)
    return buf.getvalue().encode("utf-8")


def infer_preview_logical_type(values: Sequence[str], contract_raw_type: str = "") -> str:
    """Infer preview column logical_type from contract raw_type or sampled string cells."""
    rt = contract_raw_type.strip().lower()
    if rt in ("integer", "int", "int32", "int64", "bigint", "smallint"):
        return "integer"
    if rt in ("number", "float", "float32", "float64", "double", "decimal", "numeric"):
        return "number"
    if rt in ("boolean", "bool"):
        return "boolean"
    if rt == "date":
        return "date"
    if rt in ("datetime", "timestamp", "timestamptz"):
        return "datetime"

    non_empty = [v.strip() for v in values if v.strip() != ""]
    if not non_empty:
        return "string"
    if all(v.lower() in ("true", "false") for v in non_empty):
        return "boolean"
    if all(_INT_RE.fullmatch(v) and not (len(v) > 1 and v[0] == "0") for v in non_empty):
        return "integer"
    if all((_INT_RE.fullmatch(v) or _FLOAT_RE.fullmatch(v)) for v in non_empty):
        return "number"
    if all(_DATE_RE.fullmatch(v) for v in non_empty):
        return "date"
    if all(_DATETIME_RE.match(v) for v in non_empty):
        return "datetime"
    return "string"


def _build_dcat_entry(node: Mapping[str, Any], doc: Mapping[str, Any]) -> dict[str, Any]:
    is_service = node["odkn_category"] == "service"
    entry: dict[str, Any] = {
        "@id": f"urn:odkn:{node['node_key']}",
        "@type": "dcat:DataService" if is_service else "dcat:Dataset",
        "dct:identifier": node["node_key"],
        "dct:title": node["title"],
        "dct:description": node["summary"],
        "dct:accessRights": {"@id": ACCESS_RIGHTS_URIS[node["access_rights"]]},
    }
    if node["access_rights"] != "NON_PUBLIC" and not is_service:
        dists: list[dict[str, Any]] = []
        for dist in doc.get("distributions") or []:
            if not isinstance(dist, Mapping):
                continue
            d_obj: dict[str, Any] = {"@type": "dcat:Distribution"}
            if dist.get("title"):
                d_obj["dct:title"] = str(dist["title"])
            if dist.get("media_type"):
                d_obj["dcat:mediaType"] = str(dist["media_type"])
            if dist.get("ref") and str(dist["ref"]).startswith(("http://", "https://")):
                d_obj["dcat:downloadURL"] = {"@id": str(dist["ref"])}
            if len(d_obj) > 1:
                dists.append(d_obj)
        if dists:
            entry["dcat:distribution"] = dists
    return entry


def render_catalog_jsonld(
    bundle_summaries: Sequence[Mapping[str, Any]],
    nodes: Sequence[Mapping[str, Any]],
    docs_by_key: Mapping[str, Mapping[str, Any]],
    generated_at: str,
    *,
    max_segment_bytes: int = DEFAULT_DISCOVERY_SEGMENT_BYTES,
) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Render normative W3C DCAT v3 / DCAT-AP 3.0.1 JSON-LD with automatic 12 MiB segmentation."""
    datasets: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    for node in nodes:
        cat = node["odkn_category"]
        if cat not in ("data", "service"):
            continue
        entry = _build_dcat_entry(node, docs_by_key.get(node["node_key"], {}))
        if cat == "service":
            services.append(entry)
        else:
            datasets.append(entry)

    root_doc: dict[str, Any] = {
        "@context": dict(DCAT_JSONLD_CONTEXT),
        "@type": "dcat:Catalog",
        "dct:issued": generated_at,
        "dcat:dataset": datasets,
        "dcat:service": services,
    }
    root_bytes = (canonical_json_dumps(root_doc) + "\n").encode("utf-8")
    if len(root_bytes) <= max_segment_bytes or not bundle_summaries:
        meta = {
            "path": "discovery/catalog.jsonld",
            "sha256": sha256_hex(root_bytes),
            "segmented": False,
            "segments": [],
        }
        return {"discovery/catalog.jsonld": root_bytes}, meta

    files: dict[str, bytes] = {}
    segments: list[dict[str, Any]] = []
    sub_catalog_refs: list[dict[str, Any]] = []
    for bsum in bundle_summaries:
        slug = str(bsum["bundle_slug"])
        b_datasets = [
            _build_dcat_entry(n, docs_by_key.get(n["node_key"], {}))
            for n in nodes
            if n["bundle_slug"] == slug and n["odkn_category"] == "data"
        ]
        b_services = [
            _build_dcat_entry(n, docs_by_key.get(n["node_key"], {}))
            for n in nodes
            if n["bundle_slug"] == slug and n["odkn_category"] == "service"
        ]
        sub_doc = {
            "@context": dict(DCAT_JSONLD_CONTEXT),
            "@type": "dcat:Catalog",
            "dct:identifier": slug,
            "dct:title": bsum["title"],
            "dct:issued": generated_at,
            "dcat:dataset": b_datasets,
            "dcat:service": b_services,
        }
        sub_bytes = (canonical_json_dumps(sub_doc) + "\n").encode("utf-8")
        seg_path = f"discovery/bundles/{slug}/catalog.jsonld"
        files[seg_path] = sub_bytes
        segments.append(
            {
                "bundle_slug": slug,
                "path": seg_path,
                "sha256": sha256_hex(sub_bytes),
                "bytes": len(sub_bytes),
            }
        )
        sub_catalog_refs.append({"@id": f"bundles/{slug}/catalog.jsonld", "@type": "dcat:Catalog"})

    index_doc = {
        "@context": dict(DCAT_JSONLD_CONTEXT),
        "@type": "dcat:Catalog",
        "dct:issued": generated_at,
        "dcat:catalog": sub_catalog_refs,
        "dcat:dataset": [],
        "dcat:service": [],
    }
    index_bytes = (canonical_json_dumps(index_doc) + "\n").encode("utf-8")
    files["discovery/catalog.jsonld"] = index_bytes
    meta = {
        "path": "discovery/catalog.jsonld",
        "sha256": sha256_hex(index_bytes),
        "segmented": True,
        "segments": segments,
    }
    return files, meta


def render_well_known_odkn(
    bundle_summaries: Sequence[Mapping[str, Any]],
    generated_at: str,
    exported_tlp_ceiling: str,
) -> tuple[bytes, dict[str, Any]]:
    """Render RFC 8615 `discovery/.well-known/odkn.json`."""
    payload = {
        "catalog_format_version": CATALOG_FORMAT_VERSION,
        "okf_schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "exported_tlp_ceiling": exported_tlp_ceiling,
        "bundles": [
            {
                "bundle_slug": str(b["bundle_slug"]),
                "bundle_id": str(b["bundle_id"]),
                "title": str(b["title"]),
            }
            for b in bundle_summaries
        ],
        "endpoints": {
            "catalog_manifest": "../catalog_manifest.json",
            "catalog_jsonld": "../catalog.jsonld",
            "llms_txt": "../llms.txt",
            "llms_full_txt": "../llms-full.txt",
        },
    }
    raw = (canonical_json_dumps(payload) + "\n").encode("utf-8")
    meta = {"path": "discovery/.well-known/odkn.json", "sha256": sha256_hex(raw)}
    return raw, meta


def render_llms_txt(
    bundle_summaries: Sequence[Mapping[str, Any]],
    nodes: Sequence[Mapping[str, Any]],
) -> tuple[bytes, dict[str, Any]]:
    """Render `discovery/llms.txt` containing strictly `allow_external_llm_context == True` concepts."""
    lines = [
        "# ODKN Static Catalog",
        "",
        "> Machine-verified Open Data Knowledge Network catalog (`catalog_format_version: 1.0.0`).",
        "",
    ]
    by_bundle: dict[str, list[Mapping[str, Any]]] = {}
    for n in nodes:
        if n.get("allow_external_llm_context"):
            by_bundle.setdefault(str(n["bundle_slug"]), []).append(n)

    for b in bundle_summaries:
        slug = str(b["bundle_slug"])
        b_nodes = by_bundle.get(slug, [])
        if not b_nodes:
            continue
        lines.append(f"## {b['title']} (`{slug}`)")
        lines.append("")
        for n in b_nodes:
            summary = f": {n['summary']}" if n.get("summary") else ""
            lines.append(f"- [{n['title']}]({n['rel_path']}){summary}")
        lines.append("")

    raw = ("\n".join(lines).rstrip() + "\n").encode("utf-8")
    meta = {"path": "discovery/llms.txt", "sha256": sha256_hex(raw)}
    return raw, meta


def _render_llms_full_bundle_section(
    bundle: Mapping[str, Any],
    b_nodes: Sequence[Mapping[str, Any]],
    docs_by_key: Mapping[str, Mapping[str, Any]],
) -> str:
    lines = [f"## {bundle['title']} (`{bundle['bundle_slug']}`)", ""]
    for n in b_nodes:
        doc = docs_by_key.get(n["node_key"], {})
        lines.append(f"### {n['title']} (`{n['node_key']}`)")
        lines.append("")
        if n.get("summary"):
            lines.append(str(n["summary"]))
            lines.append("")
        body = str(doc.get("markdown_body") or "").strip()
        if body:
            lines.append(body)
            lines.append("")
        schema_md = str(doc.get("synthesized_schema_markdown") or "").strip()
        if schema_md:
            lines.append(schema_md)
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_llms_full_txt(
    bundle_summaries: Sequence[Mapping[str, Any]],
    nodes: Sequence[Mapping[str, Any]],
    docs_by_key: Mapping[str, Mapping[str, Any]],
    *,
    max_segment_bytes: int = DEFAULT_DISCOVERY_SEGMENT_BYTES,
) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Render `discovery/llms-full.txt` (`allow_external_llm_context == True` only) with 12 MiB segmentation."""
    by_bundle: dict[str, list[Mapping[str, Any]]] = {}
    for n in nodes:
        if n.get("allow_external_llm_context"):
            by_bundle.setdefault(str(n["bundle_slug"]), []).append(n)

    header = "# ODKN Static Catalog (Full External-LLM Context)\n\n"
    sections: list[tuple[str, str]] = []
    for b in bundle_summaries:
        slug = str(b["bundle_slug"])
        b_nodes = by_bundle.get(slug, [])
        if b_nodes:
            sections.append((slug, _render_llms_full_bundle_section(b, b_nodes, docs_by_key)))

    full_text = header + "\n".join(sec for _, sec in sections)
    full_bytes = full_text.encode("utf-8")
    if len(full_bytes) <= max_segment_bytes or not sections:
        meta = {
            "path": "discovery/llms-full.txt",
            "sha256": sha256_hex(full_bytes),
            "segmented": False,
            "segments": [],
        }
        return {"discovery/llms-full.txt": full_bytes}, meta

    files: dict[str, bytes] = {}
    segments: list[dict[str, Any]] = []
    index_lines = [header.rstrip(), "", "## Segmented Bundles", ""]
    for slug, sec in sections:
        seg_bytes = (f"# {slug}\n\n" + sec).encode("utf-8")
        seg_path = f"discovery/bundles/{slug}/llms-full.txt"
        files[seg_path] = seg_bytes
        segments.append(
            {
                "bundle_slug": slug,
                "path": seg_path,
                "sha256": sha256_hex(seg_bytes),
                "bytes": len(seg_bytes),
            }
        )
        index_lines.append(f"- [{slug}](bundles/{slug}/llms-full.txt)")

    index_bytes = ("\n".join(index_lines) + "\n").encode("utf-8")
    files["discovery/llms-full.txt"] = index_bytes
    meta = {
        "path": "discovery/llms-full.txt",
        "sha256": sha256_hex(index_bytes),
        "segmented": True,
        "segments": segments,
    }
    return files, meta
