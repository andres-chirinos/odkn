"""ODKN v0.3 bundle validator (Layer 1 OKF + x-odkn, Layer 2/3, FIRST TLP 2.0, IPI/PII)."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from .models import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    WRAPPER_PROVENANCE_OFFICIAL,
    WRAPPER_PROVENANCE_THIRD_PARTY,
    Finding,
    sort_findings,
)
from .okf import (
    BundleFS,
    ConceptEntry,
    parse_document,
    parse_timestamp,
    resolve_bundle_path,
    walk_concepts,
    walk_navigation_files,
)
from .schemas import load_default_validator
from .tlp import (
    TLP_AMBER,
    TLP_CLEAR,
    TLP_GREEN,
    TLP_RED,
    extract_bundle_tlp_ceiling,
    extract_tlp_tags,
    parse_tlp,
    tlp_rank,
)

REDISTRIBUTABLE_SPDX = {
    "CC0-1.0", "CC-BY-4.0", "CC-BY-SA-4.0", "ODbL-1.0", "PDDL-1.0", "MIT", "Apache-2.0",
}
RECOMMENDED_SKOS = {
    "skos:broader", "skos:narrower", "skos:related", "skos:exactMatch",
    "skos:closeMatch", "skos:broadMatch", "skos:narrowMatch", "skos:relatedMatch",
    "dct:spatial", "dct:conformsTo", "dcat:theme",
}
RECOMMENDED_PROV = {"prov:wasDerivedFrom", "prov:wasGeneratedBy", "prov:used"}
DEFAULT_TYPE_CATEGORY = {
    "concept": "generic", "reference": "generic", "policy": "generic",
    "glossary term": "generic", "taxonomy": "generic", "playbook": "generic",
    "dataset": "data", "data": "data", "table": "data",
    "bigquery table": "data", "bigquery dataset": "data",
    "data product": "data", "distribution": "data", "file": "data",
    "service": "service", "api": "service", "api endpoint": "service",
    "stream": "service", "topic": "service",
    "metric": "metric", "indicator": "metric",
    "attested computation": "computation", "pipeline": "computation",
    "transformation": "computation", "job": "computation",
}
DATA_CONTRACT_PREFIXES = (
    "odcs/", "tableschema/", "jsonschema/", "avro/", "parquet/", "iceberg-rest/",
    "dcat/", "ogc-wfs/", "ogc-wms/", "ogc-api/", "ckan/", "stac/", "openapi/",
)
SERVICE_CONTRACT_PREFIXES = (
    "openapi/", "asyncapi/", "graphql/", "protobuf/",
    "ogc-wfs/", "ogc-wms/", "ogc-api/", "ckan/", "stac/",
)
DISALLOWED_CURIE_SCHEMES = {"http", "https", "urn", "mailto", "file", "data", "javascript", "ftp"}
SENSITIVE_COLS = {"email", "correo", "telefono", "phone", "ci", "dni", "ssn", "passport", "pasaporte"}

FORBIDDEN_CLI_SHELL_RE = re.compile(r"^(sh|bash|zsh|cmd|powershell)(\.exe)?$")
OCI_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
FORBIDDEN_CLI_KEYS = ("env_allowlist", "secret_ref", "env", "binary_sha256")

HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
CARD_DIGITS_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


@dataclass
class ValidationOptions:
    schema_path: str = ""
    access_schema_path: str = ""
    policy_schema_path: str = ""
    manifest_schema_path: str = ""
    min_trust: str = "discovery"
    check_crosswalk: bool = False


def validate_bundle_dir(bundle_root: str | Path, opts: ValidationOptions | None = None) -> list[Finding]:
    return validate_bundle_fs(BundleFS(root_dir=Path(bundle_root)), opts)


def validate_bundle_fs(bundle: BundleFS, opts: ValidationOptions | None = None) -> list[Finding]:
    opts = opts or ValidationOptions()
    fm_schema = load_default_validator("odkn-frontmatter", opts.schema_path)
    access_schema = load_default_validator("odkn-access-descriptor", opts.access_schema_path)
    policy_schema = load_default_validator("odkn-governance-hint", opts.policy_schema_path)
    manifest_schema = load_default_validator("odkn-manifest", opts.manifest_schema_path)

    findings: list[Finding] = []
    idx_fm: dict[str, Any] | None = None
    prefixes: dict[str, str] = {}
    type_map: dict[str, str] = {}
    bundle_license = ""

    if bundle.exists("index.md"):
        try:
            idx_doc = parse_document(bundle.read_bytes("index.md"))
        except Exception as exc:
            findings.append(Finding(code="ODKN-E001", severity=SEVERITY_ERROR, path="index.md", message=str(exc)))
        else:
            idx_fm = idx_doc.frontmatter
            if isinstance(idx_fm.get("license"), str):
                bundle_license = idx_fm["license"]
            if idx_fm.get("x-odkn") is not None:
                err_msg = _validate_schema(fm_schema, _normalize_frontmatter(idx_fm))
                if err_msg:
                    findings.append(Finding(
                        code="ODKN-E002", severity=SEVERITY_ERROR, path="index.md",
                        message=f"schema validation failed: {err_msg}",
                    ))
            xodkn = idx_fm.get("x-odkn")
            if isinstance(xodkn, dict):
                if isinstance(xodkn.get("prefixes"), dict):
                    for k, v in xodkn["prefixes"].items():
                        if isinstance(v, str):
                            prefixes[k] = v
                if isinstance(xodkn.get("type_map"), dict):
                    for k, v in xodkn["type_map"].items():
                        if isinstance(v, str):
                            type_map[k.lower()] = v

    concepts = walk_concepts(bundle)
    _, concept_tlp_by_id, tlp_findings = _validate_tlp_and_visibility(idx_fm, concepts)
    findings.extend(tlp_findings)

    for c in concepts:
        findings.extend(_validate_concept(bundle, c, fm_schema, prefixes, type_map, bundle_license))

    findings.extend(_validate_access_and_governance(
        bundle, concepts, concept_tlp_by_id, access_schema, policy_schema, manifest_schema,
    ))

    # Dedicated IPI pass over all **/index.md and **/log.md navigation files (OKF §8/§9).
    for nav_rel in walk_navigation_files(bundle):
        nav_text = bundle.read_bytes(nav_rel).decode("utf-8", errors="replace")
        ipi_msg = scan_ipi(nav_text)
        if ipi_msg:
            findings.append(
                Finding(
                    code="ODKN-W006",
                    subcode="IPI_DETECTED",
                    severity=SEVERITY_WARNING,
                    path=nav_rel,
                    message=ipi_msg,
                )
            )

    if opts.check_crosswalk:
        from .crosswalk import validate_crosswalks_and_variables

        findings.extend(validate_crosswalks_and_variables(bundle))

    return sort_findings(findings)


def _validate_schema(validator: Draft202012Validator, instance: Any) -> str:
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    if not errors:
        return ""
    return errors[0].message


def _normalize_yaml_value(val: Any) -> Any:
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, dict):
        return {k: _normalize_yaml_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_normalize_yaml_value(v) for v in val]
    return val


def _normalize_frontmatter(fm: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in fm.items():
        if v is None or v == "" or (isinstance(v, list) and len(v) == 0):
            continue
        out[k] = _normalize_yaml_value(v)
    return out


def _as_list(val: Any) -> list[dict[str, Any]]:
    if isinstance(val, dict):
        return [val]
    if isinstance(val, list):
        return [x for x in val if isinstance(x, dict)]
    return []


def _resolve_category(fm: dict[str, Any], xodkn: dict[str, Any], type_map: dict[str, str]) -> str:
    cls = xodkn.get("class")
    if isinstance(cls, str) and cls:
        return cls
    typ = fm.get("type")
    if isinstance(typ, str) and typ:
        low = typ.lower()
        if low in type_map:
            return type_map[low]
        if low in DEFAULT_TYPE_CATEGORY:
            return DEFAULT_TYPE_CATEGORY[low]
    return "generic"


def _validate_ref(ref: str, prefixes: dict[str, str]) -> str:
    if ref.startswith("https://") or ref.startswith("http://"):
        return ""
    if ":" not in ref:
        return "must be http(s):// URI or declared CURIE"
    prefix = ref.split(":", 1)[0]
    if prefix in DISALLOWED_CURIE_SCHEMES:
        return f"disallowed URI scheme {prefix!r}"
    if prefix not in prefixes:
        return f"undeclared CURIE prefix {prefix!r}"
    return ""


def scan_ipi(text: str) -> str:
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            return f"IPI detected: invisible Unicode tag U+{cp:04X}"
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            return f"IPI detected: bidirectional control character U+{cp:04X}"
        if cp in (0x200B, 0x200C, 0x200D, 0xFEFF):
            return f"IPI detected: zero-width character U+{cp:04X}"
    if HTML_COMMENT_RE.search(text):
        return "IPI detected: hidden HTML comment"
    return ""


def scan_pii(text: str) -> str:
    if EMAIL_PII_RE.search(text):
        return "PII detected: email address in archived distribution"
    for m in CARD_DIGITS_RE.findall(text):
        digits = "".join(ch for ch in m if ch.isdigit())
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return "PII detected: Luhn-valid card number in archived distribution"
    nl = text.find("\n")
    if nl > 0:
        for col in text[:nl].lower().split(","):
            col = col.strip().strip("\"'")
            if col in SENSITIVE_COLS:
                return f"PII detected: sensitive column header {col!r}"
    return ""


def _luhn_valid(digits: str) -> bool:
    total = 0
    alt = False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _validate_concept(
    bundle: BundleFS,
    c: ConceptEntry,
    fm_schema: Draft202012Validator,
    prefixes: dict[str, str],
    type_map: dict[str, str],
    bundle_license: str,
) -> list[Finding]:
    findings: list[Finding] = []
    fm = c.doc.frontmatter

    ipi_reason = scan_ipi(c.raw.decode("utf-8", errors="replace"))
    if ipi_reason:
        findings.append(Finding(
            code="ODKN-W006", subcode="IPI_DETECTED", severity=SEVERITY_WARNING,
            concept_id=c.concept_id, path=c.rel_path, message=ipi_reason,
        ))

    for warn in c.doc.ambiguous_yaml11_keys:
        findings.append(Finding(
            code="ODKN-W007", subcode="YAML_11_AMBIGUOUS_SCALAR", severity=SEVERITY_WARNING,
            concept_id=c.concept_id, path=c.rel_path, message=warn,
        ))

    raw_x = fm.get("x-odkn")
    if raw_x is None:
        return findings
    if not isinstance(raw_x, dict):
        findings.append(Finding(
            code="ODKN-E001", severity=SEVERITY_ERROR, concept_id=c.concept_id,
            path=c.rel_path, message="x-odkn must be a YAML mapping",
        ))
        return findings
    xodkn = raw_x

    if xodkn.get("drift") is not None:
        findings.append(Finding(
            code="ODKN-W007", subcode="LEGACY_INLINE_DRIFT", severity=SEVERITY_WARNING,
            concept_id=c.concept_id, path=c.rel_path,
            message="inline x-odkn.drift is deprecated in v0.3; move drift state to refs/heads/odkn-drift",
        ))

    err_msg = _validate_schema(fm_schema, _normalize_frontmatter(fm))
    if err_msg:
        findings.append(Finding(
            code="ODKN-E002", severity=SEVERITY_ERROR, concept_id=c.concept_id,
            path=c.rel_path, message=f"schema validation failed: {err_msg}",
        ))

    category = _resolve_category(fm, xodkn, type_map)
    is_deprecated = fm.get("status") == "deprecated"

    concept_license = bundle_license
    for entry in _as_list(xodkn.get("metadata")):
        if isinstance(entry.get("license"), str) and entry["license"]:
            concept_license = entry["license"]
            break

    contracts = _as_list(xodkn.get("contracts"))
    if contracts and category in ("generic", "metric", "computation"):
        findings.append(Finding(
            code="ODKN-W001", severity=SEVERITY_WARNING, concept_id=c.concept_id,
            path=c.rel_path, message=f"contracts present on category {category!r}",
        ))
    for ctr in contracts:
        std = str(ctr.get("standard") or "")
        if category == "data" and not std.startswith(DATA_CONTRACT_PREFIXES):
            findings.append(Finding(
                code="ODKN-W003", severity=SEVERITY_WARNING, concept_id=c.concept_id,
                path=c.rel_path, message=f"contract standard {std!r} incompatible with category data",
            ))
        if category == "service" and not std.startswith(SERVICE_CONTRACT_PREFIXES):
            findings.append(Finding(
                code="ODKN-W003", severity=SEVERITY_WARNING, concept_id=c.concept_id,
                path=c.rel_path, message=f"contract standard {std!r} incompatible with category service",
            ))

    lineage = _as_list(xodkn.get("lineage"))
    if lineage and category == "generic":
        findings.append(Finding(
            code="ODKN-W002", severity=SEVERITY_WARNING, concept_id=c.concept_id,
            path=c.rel_path, message="lineage present on category generic",
        ))
    for lin in lineage:
        rel = lin.get("relation")
        if isinstance(rel, str) and rel and rel not in RECOMMENDED_PROV:
            findings.append(Finding(
                code="ODKN-W004", severity=SEVERITY_WARNING, concept_id=c.concept_id,
                path=c.rel_path, message=f"non-standard PROV relation {rel!r}",
            ))

    relations = _as_list(xodkn.get("relations"))
    for rel in relations:
        pred = rel.get("predicate")
        if isinstance(pred, str) and pred and pred not in RECOMMENDED_SKOS:
            findings.append(Finding(
                code="ODKN-W004", severity=SEVERITY_WARNING, concept_id=c.concept_id,
                path=c.rel_path, message=f"non-standard SKOS predicate {pred!r}",
            ))

    coverage = xodkn.get("coverage")
    if isinstance(coverage, dict):
        bbox = coverage.get("spatial_bbox")
        if isinstance(bbox, list) and len(bbox) == 4 and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in bbox):
            west, south, east, north = bbox
            if not (-180 <= west <= 180 and -180 <= east <= 180 and -90 <= south <= 90 and -90 <= north <= 90 and south <= north):
                findings.append(Finding(
                    code="ODKN-E002", subcode="COVERAGE_INVALID", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=c.rel_path,
                    message=f"invalid WGS84 RFC 7946 spatial_bbox {bbox!r} (expected -180..180, -90..90, south <= north)",
                ))
        temporal = coverage.get("temporal")
        if isinstance(temporal, dict) and temporal.get("start") and temporal.get("end"):
            dt_start = parse_timestamp(temporal.get("start"))
            dt_end = parse_timestamp(temporal.get("end"))
            if dt_start is not None and dt_end is not None and dt_start > dt_end:
                findings.append(Finding(
                    code="ODKN-E002", subcode="COVERAGE_INVALID", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=c.rel_path,
                    message=f"coverage temporal start {temporal.get('start')!r} is after end {temporal.get('end')!r}",
                ))

    def check_entries(section: str, entries: list[dict[str, Any]], require_hash_on_dual: bool, deprecated_err: bool) -> None:
        for entry in entries:
            p_val = str(entry.get("path") or "")
            r_val = str(entry.get("ref") or "")
            h_val = str(entry.get("sha256") or "")
            if not p_val and not r_val:
                findings.append(Finding(
                    code="ODKN-E002", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                    path=c.rel_path, message=f"{section} entry missing both path and ref",
                ))
                continue
            if r_val:
                ref_err = _validate_ref(r_val, prefixes)
                if ref_err:
                    findings.append(Finding(
                        code="ODKN-E004", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                        path=c.rel_path, message=f"{section} ref {r_val!r}: {ref_err}",
                    ))
            if is_deprecated and r_val and (not p_val or (require_hash_on_dual and not h_val)):
                if deprecated_err:
                    findings.append(Finding(
                        code="ODKN-E006", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                        path=c.rel_path, message=f"deprecated concept {section} entry with ref requires local path and sha256",
                    ))
                elif section in ("relations", "lineage"):
                    findings.append(Finding(
                        code="ODKN-W005", severity=SEVERITY_WARNING, concept_id=c.concept_id,
                        path=c.rel_path, message=f"deprecated concept {section} entry uses ref without local path",
                    ))
            if p_val:
                try:
                    resolved = resolve_bundle_path(c.rel_path, p_val)
                except ValueError as exc:
                    findings.append(Finding(
                        code="ODKN-E003", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                        path=c.rel_path, message=f"{section} path {p_val!r}: {exc}",
                    ))
                    continue
                try:
                    data = bundle.read_bytes(resolved)
                except FileNotFoundError as exc:
                    findings.append(Finding(
                        code="ODKN-E003", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                        path=c.rel_path, message=f"{section} path {p_val!r} not readable: {exc}",
                    ))
                    continue
                if require_hash_on_dual and r_val and not h_val:
                    findings.append(Finding(
                        code="ODKN-E005", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                        path=c.rel_path, message=f"{section} entry with both path and ref requires sha256",
                    ))
                if h_val:
                    actual = hashlib.sha256(data).hexdigest()
                    if actual.lower() != h_val.lower():
                        findings.append(Finding(
                            code="ODKN-E005", severity=SEVERITY_ERROR, concept_id=c.concept_id,
                            path=resolved, message=f"sha256 mismatch for {resolved}: expected {h_val}, got {actual}",
                        ))
                if is_deprecated and section == "distributions":
                    findings.extend(_validate_deprecated_raw(c.concept_id, resolved, data, concept_license))

    check_entries("metadata", _as_list(xodkn.get("metadata")), True, True)
    check_entries("contracts", contracts, True, True)
    check_entries("lineage", lineage, False, False)
    check_entries("relations", relations, False, False)
    check_entries("distributions", _as_list(xodkn.get("distributions")), False, False)
    check_entries("in_series", _as_list(xodkn.get("in_series")), False, False)
    return findings


def _validate_deprecated_raw(concept_id: str, resolved: str, data: bytes, license_id: str) -> list[Finding]:
    findings: list[Finding] = []
    if license_id not in REDISTRIBUTABLE_SPDX:
        findings.append(Finding(
            code="ODKN-E006", subcode="DEPRECATED_LICENSE_NOT_REDISTRIBUTABLE", severity=SEVERITY_ERROR,
            concept_id=concept_id, path=resolved,
            message=f"archived raw distribution requires redistributable SPDX license, got {license_id!r}",
        ))
    if len(data) > (10 << 20):
        findings.append(Finding(
            code="ODKN-E006", subcode="DEPRECATED_RAW_TOO_LARGE", severity=SEVERITY_ERROR,
            concept_id=concept_id, path=resolved,
            message=f"archived raw distribution exceeds 10 MiB ({len(data)} bytes)",
        ))
    text = data.decode("utf-8", errors="replace")
    if reason := scan_ipi(text):
        findings.append(Finding(
            code="ODKN-E006", subcode="DEPRECATED_RAW_IPI", severity=SEVERITY_ERROR,
            concept_id=concept_id, path=resolved, message=reason,
        ))
    if reason := scan_pii(text):
        findings.append(Finding(
            code="ODKN-E006", subcode="DEPRECATED_RAW_PII", severity=SEVERITY_ERROR,
            concept_id=concept_id, path=resolved, message=reason,
        ))
    return findings


def _validate_tlp_and_visibility(
    idx_fm: dict[str, Any] | None,
    concepts: list[ConceptEntry],
) -> tuple[str, dict[str, str], list[Finding]]:
    findings: list[Finding] = []
    bundle_ceiling = ""
    concept_tlp_by_id: dict[str, str] = {}
    concept_tlp_by_path: dict[str, str] = {}

    raw_ceiling, present = extract_bundle_tlp_ceiling(idx_fm)
    if present:
        if raw_ceiling == TLP_RED:
            findings.append(Finding(
                code="ODKN-E011", subcode="TLP_RED_IN_GIT", severity=SEVERITY_ERROR, path="index.md",
                message="TLP:RED MUST NOT be published in an ODKN Git repository (x-odkn.tlp_ceiling)",
            ))
        else:
            canon, _, ok = parse_tlp(raw_ceiling)
            if ok:
                bundle_ceiling = canon
            else:
                findings.append(Finding(
                    code="ODKN-E011", subcode="TLP_TAG_INVALID", severity=SEVERITY_ERROR, path="index.md",
                    message=f"invalid x-odkn.tlp_ceiling {raw_ceiling!r}",
                ))

    ceiling_rank = tlp_rank(bundle_ceiling)
    for c in concepts:
        fm = c.doc.frontmatter
        valid, invalid = extract_tlp_tags(fm)
        for inv in invalid:
            findings.append(Finding(
                code="ODKN-E011", subcode="TLP_TAG_INVALID", severity=SEVERITY_ERROR,
                concept_id=c.concept_id, path=c.rel_path,
                message=f"invalid TLP tag {inv!r}; use uppercase FIRST TLP 2.0 labels",
            ))

        has_red = TLP_RED in valid
        if has_red:
            findings.append(Finding(
                code="ODKN-E011", subcode="TLP_RED_IN_GIT", severity=SEVERITY_ERROR,
                concept_id=c.concept_id, path=c.rel_path,
                message="TLP:RED MUST NOT be published in an ODKN Git repository",
            ))
        if len(valid) > 1:
            findings.append(Finding(
                code="ODKN-E011", subcode="TLP_MULTIPLE_TAGS", severity=SEVERITY_ERROR,
                concept_id=c.concept_id, path=c.rel_path,
                message=f"concept declares multiple TLP tags ({', '.join(valid)})",
            ))
        if ceiling_rank > 0:
            for t in valid:
                if t != TLP_RED and tlp_rank(t) > ceiling_rank:
                    findings.append(Finding(
                        code="ODKN-E011", subcode="TLP_CEILING_EXCEEDED", severity=SEVERITY_ERROR,
                        concept_id=c.concept_id, path=c.rel_path,
                        message=f"concept tag {t} exceeds bundle x-odkn.tlp_ceiling {bundle_ceiling}",
                    ))
                    break

        effective = max(valid, key=tlp_rank) if valid else bundle_ceiling
        if effective:
            concept_tlp_by_id[c.concept_id] = effective
            concept_tlp_by_path[c.rel_path] = effective

        if fm.get("hidden") is True:
            findings.append(Finding(
                code="ODKN-W013", subcode="INLINE_HIDDEN_FLAG", severity=SEVERITY_WARNING,
                concept_id=c.concept_id, path=c.rel_path,
                message="frontmatter declares hidden: true; Git is an indivisible trust boundary",
            ))
        vis = fm.get("visibility")
        if isinstance(vis, str) and vis.strip() and vis.strip().lower() != "public":
            findings.append(Finding(
                code="ODKN-W013", subcode="INLINE_HIDDEN_FLAG", severity=SEVERITY_WARNING,
                concept_id=c.concept_id, path=c.rel_path,
                message=f"frontmatter declares visibility: {vis.strip()!r}; Git is an indivisible trust boundary",
            ))

    for c in concepts:
        src_tlp = concept_tlp_by_id.get(c.concept_id, "")
        src_rank = tlp_rank(src_tlp)
        if src_rank == 0:
            continue
        for local_p in _collect_structured_local_paths(c):
            try:
                resolved = resolve_bundle_path(c.rel_path, local_p)
            except ValueError:
                continue
            target_tlp = concept_tlp_by_path.get(resolved) or concept_tlp_by_path.get(resolved + ".md", "")
            if target_tlp and tlp_rank(target_tlp) > src_rank:
                findings.append(Finding(
                    code="ODKN-E011", subcode="TLP_UPWARD_REFERENCE", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=c.rel_path,
                    message=f"concept ({src_tlp}) references higher-TLP local concept {resolved} ({target_tlp})",
                ))

    return bundle_ceiling, concept_tlp_by_id, findings


def _collect_structured_local_paths(c: ConceptEntry) -> list[str]:
    paths: list[str] = []
    fm = c.doc.frontmatter
    sup = fm.get("superseded_by")
    if isinstance(sup, str) and sup and not sup.startswith(("http://", "https://")) and ":" not in sup:
        paths.append(sup)
    xodkn = fm.get("x-odkn")
    if isinstance(xodkn, dict):
        for sec in ("metadata", "contracts", "lineage", "relations", "distributions", "in_series"):
            for entry in _as_list(xodkn.get(sec)):
                p = entry.get("path")
                if isinstance(p, str) and p:
                    paths.append(p)
    return paths


def _validate_access_and_governance(
    bundle: BundleFS,
    concepts: list[ConceptEntry],
    concept_tlp_by_id: dict[str, str],
    access_schema: Draft202012Validator,
    policy_schema: Draft202012Validator,
    manifest_schema: Draft202012Validator,
) -> list[Finding]:
    findings: list[Finding] = []
    known = {c.concept_id: c for c in concepts}

    for c in concepts:
        policy_path = f".odkn/policy/{c.concept_id}.policy.json"
        has_policy = bundle.exists(policy_path)
        access_path = f".odkn/access/{c.concept_id}.access.json"
        if bundle.exists(access_path):
            findings.extend(_validate_concept_access(
                c, access_path, bundle.read_bytes(access_path), has_policy, access_schema,
            ))
        if has_policy:
            findings.extend(_validate_concept_policy(
                bundle, c, policy_path, bundle.read_bytes(policy_path), policy_schema,
                concept_tlp_by_id.get(c.concept_id, ""),
            ))

    for dir_name, suffix in ((".odkn/access", ".access.json"), (".odkn/policy", ".policy.json")):
        for rel in bundle.list_files(dir_name):
            if not rel.endswith(suffix):
                continue
            cid = rel[len(dir_name) + 1 : -len(suffix)]
            if cid not in known:
                findings.append(Finding(
                    code="ODKN-E003", subcode="ORPHAN_DESCRIPTOR", severity=SEVERITY_ERROR,
                    concept_id=cid, path=rel, message=f"orphan descriptor {rel} has no matching {cid}.md concept",
                ))

    if bundle.exists(".odkn/manifest.json"):
        try:
            doc = json.loads(bundle.read_bytes(".odkn/manifest.json").decode("utf-8"))
        except Exception as exc:
            findings.append(Finding(
                code="ODKN-E002", severity=SEVERITY_ERROR, path=".odkn/manifest.json",
                message=f"invalid JSON in .odkn/manifest.json: {exc}",
            ))
        else:
            err_msg = _validate_schema(manifest_schema, doc)
            if err_msg:
                findings.append(Finding(
                    code="ODKN-E002", severity=SEVERITY_ERROR, path=".odkn/manifest.json",
                    message=f"manifest schema validation failed: {err_msg}",
                ))

    return findings


def _collect_xodkn_locators(c: ConceptEntry) -> tuple[set[str], set[str]]:
    dist_refs: set[str] = set()
    contract_refs: set[str] = set()
    xodkn = c.doc.frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return dist_refs, contract_refs
    for key, dst in (("distributions", dist_refs), ("contracts", contract_refs)):
        for entry in _as_list(xodkn.get(key)):
            if isinstance(entry.get("ref"), str) and entry["ref"]:
                dst.add(entry["ref"])
            if isinstance(entry.get("path"), str) and entry["path"]:
                p = entry["path"]
                dst.add(p)
                try:
                    dst.add(resolve_bundle_path(c.rel_path, p))
                except ValueError:
                    pass
    return dist_refs, contract_refs


def _validate_concept_access(
    c: ConceptEntry,
    access_path: str,
    raw: bytes,
    has_policy: bool,
    schema: Draft202012Validator,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return [Finding(
            code="ODKN-E010", subcode="ACCESS_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=access_path, message=f"invalid JSON in access descriptor: {exc}",
        )]

    err_msg = _validate_schema(schema, doc)
    if err_msg:
        findings.append(Finding(
            code="ODKN-E010", subcode="ACCESS_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=access_path, message=f"access descriptor schema validation failed: {err_msg}",
        ))

    if not isinstance(doc, dict):
        return findings

    if doc.get("concept_id") != c.concept_id:
        findings.append(Finding(
            code="ODKN-E010", subcode="ACCESS_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=access_path,
            message=f"concept_id {doc.get('concept_id')!r} does not match expected {c.concept_id!r}",
        ))

    dist_refs, contract_refs = _collect_xodkn_locators(c)
    needs_policy = False
    for idx, res in enumerate(doc.get("resources") or []):
        if not isinstance(res, dict):
            continue
        for key in FORBIDDEN_CLI_KEYS:
            if key in res:
                findings.append(Finding(
                    code="ODKN-E010", subcode="CLI_FORBIDDEN_FIELD", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=access_path,
                    message=f"resources[{idx}] contains prohibited key {key!r}",
                ))
        kind = res.get("access_kind")
        if kind == "tabular-descriptor":
            dref = res.get("distribution_ref") or ""
            if not dref or dref not in dist_refs:
                findings.append(Finding(
                    code="ODKN-E003", subcode="ACCESS_REF_INVALID", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=access_path,
                    message=f"resources[{idx}].distribution_ref {dref!r} not found in x-odkn.distributions[]",
                ))
            cref = res.get("contract_ref") or ""
            if cref and cref not in contract_refs:
                findings.append(Finding(
                    code="ODKN-E003", subcode="ACCESS_REF_INVALID", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=access_path,
                    message=f"resources[{idx}].contract_ref {cref!r} not found in x-odkn.contracts[]",
                ))
            if res.get("max_bytes_hint") is None:
                findings.append(Finding(
                    code="ODKN-W011", subcode="TABULAR_UNBOUNDED_HINT", severity=SEVERITY_WARNING,
                    concept_id=c.concept_id, path=access_path,
                    message=f"resources[{idx}] tabular-descriptor omits max_bytes_hint",
                ))
        elif kind == "api-stream":
            if res.get("protocol") == "openapi-3.1":
                cref = res.get("contract_ref") or ""
                if not cref or cref not in contract_refs:
                    findings.append(Finding(
                        code="ODKN-E003", subcode="ACCESS_REF_INVALID", severity=SEVERITY_ERROR,
                        concept_id=c.concept_id, path=access_path,
                        message=f"resources[{idx}].contract_ref {cref!r} not found in x-odkn.contracts[]",
                    ))
        elif kind == "data-service":
            dref = res.get("distribution_ref") or ""
            if dref and dref not in dist_refs:
                findings.append(Finding(
                    code="ODKN-E003", subcode="ACCESS_REF_INVALID", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=access_path,
                    message=f"resources[{idx}].distribution_ref {dref!r} not found in x-odkn.distributions[]",
                ))
            cref = res.get("contract_ref") or ""
            if cref and cref not in contract_refs:
                findings.append(Finding(
                    code="ODKN-E003", subcode="ACCESS_REF_INVALID", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=access_path,
                    message=f"resources[{idx}].contract_ref {cref!r} not found in x-odkn.contracts[]",
                ))
            if res.get("read_only") is False:
                needs_policy = True
        elif kind == "server-sql":
            needs_policy = True
        elif kind == "cli-sandbox":
            needs_policy = True
            findings.extend(_validate_cli_sandbox(c.concept_id, access_path, idx, res))

    if needs_policy and not has_policy:
        findings.append(Finding(
            code="ODKN-W012", subcode="PROTECTED_ACCESS_NO_POLICY", severity=SEVERITY_WARNING,
            concept_id=c.concept_id, path=access_path,
            message="concept declares protected or writable access without .odkn/policy/<concept_id>.policy.json",
        ))
    return findings


def _validate_cli_sandbox(concept_id: str, access_path: str, idx: int, res: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    wp = res.get("wrapper_provenance")
    if wp not in (WRAPPER_PROVENANCE_OFFICIAL, WRAPPER_PROVENANCE_THIRD_PARTY):
        findings.append(Finding(
            code="ODKN-E010", subcode="ACCESS_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=concept_id, path=access_path,
            message=f"resources[{idx}].wrapper_provenance must be official-custodian or third-party-adapter",
        ))
    bin_id = str(res.get("binary_id") or "")
    if FORBIDDEN_CLI_SHELL_RE.match(bin_id.lower()):
        findings.append(Finding(
            code="ODKN-E010", subcode="CLI_FORBIDDEN_FIELD", severity=SEVERITY_ERROR,
            concept_id=concept_id, path=access_path,
            message=f"resources[{idx}].binary_id {bin_id!r} is a prohibited shell binary",
        ))
    if res.get("execution_mode") == "oci-ro":
        digest = str(res.get("container_image_digest") or "")
        if not OCI_DIGEST_RE.match(digest):
            findings.append(Finding(
                code="ODKN-E010", subcode="ACCESS_SCHEMA_INVALID", severity=SEVERITY_ERROR,
                concept_id=concept_id, path=access_path,
                message=f"resources[{idx}] execution_mode oci-ro requires valid sha256 container_image_digest",
            ))
    seen_dd = False
    for j, item in enumerate(res.get("argv_template") or []):
        if isinstance(item, str):
            if item == "--":
                seen_dd = True
            if FORBIDDEN_CLI_SHELL_RE.match(item.lower()):
                findings.append(Finding(
                    code="ODKN-E010", subcode="CLI_FORBIDDEN_FIELD", severity=SEVERITY_ERROR,
                    concept_id=concept_id, path=access_path,
                    message=f"resources[{idx}].argv_template[{j}] contains prohibited shell {item!r}",
                ))
        elif isinstance(item, dict) and not seen_dd:
            findings.append(Finding(
                code="ODKN-E010", subcode="CLI_FORBIDDEN_FIELD", severity=SEVERITY_ERROR,
                concept_id=concept_id, path=access_path,
                message=f"resources[{idx}].argv_template[{j}] placeholder must appear after '--' separator",
            ))
            break
    return findings


def _validate_concept_policy(
    bundle: BundleFS,
    c: ConceptEntry,
    policy_path: str,
    raw: bytes,
    schema: Draft202012Validator,
    effective_tlp: str,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return [Finding(
            code="ODKN-E009", subcode="POLICY_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=policy_path, message=f"invalid JSON in governance hint: {exc}",
        )]

    err_msg = _validate_schema(schema, doc)
    if err_msg:
        findings.append(Finding(
            code="ODKN-E009", subcode="POLICY_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=policy_path, message=f"governance hint schema validation failed: {err_msg}",
        ))

    if not isinstance(doc, dict):
        return findings

    if doc.get("authoritative") is not False:
        findings.append(Finding(
            code="ODKN-E009", subcode="POLICY_AUTHORITATIVE_TRUE", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=policy_path,
            message='governance hint must explicitly declare "authoritative": false',
        ))

    if doc.get("concept_id") != c.concept_id:
        findings.append(Finding(
            code="ODKN-E009", subcode="POLICY_SCHEMA_INVALID", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=policy_path,
            message=f"concept_id {doc.get('concept_id')!r} does not match expected {c.concept_id!r}",
        ))

    odrl = doc.get("odrl_policy_ref")
    if isinstance(odrl, dict):
        odrl_path = str(odrl.get("path") or "")
        clean_ref = posixpath.normpath(odrl_path.lstrip("/"))
        if not clean_ref.startswith(".odkn/policy/") or ".." in odrl_path:
            findings.append(Finding(
                code="ODKN-E003", subcode="POLICY_REF_INVALID", severity=SEVERITY_ERROR,
                concept_id=c.concept_id, path=policy_path,
                message=f"odrl_policy_ref.path {odrl_path!r} must stay confined under .odkn/policy/",
            ))
        elif not bundle.exists(clean_ref):
            findings.append(Finding(
                code="ODKN-E003", subcode="POLICY_REF_INVALID", severity=SEVERITY_ERROR,
                concept_id=c.concept_id, path=policy_path,
                message=f"odrl_policy_ref.path {clean_ref!r} not found in bundle",
            ))
        else:
            actual = hashlib.sha256(bundle.read_bytes(clean_ref)).hexdigest()
            declared = str(odrl.get("sha256") or "")
            if actual.lower() != declared.lower():
                findings.append(Finding(
                    code="ODKN-E005", subcode="POLICY_HASH_MISMATCH", severity=SEVERITY_ERROR,
                    concept_id=c.concept_id, path=policy_path,
                    message=f"odrl_policy_ref.sha256 mismatch for {clean_ref}",
                ))

    tier = str(doc.get("access_tier_hint") or "")
    guardrails = doc.get("client_guardrails") or {}
    allow_llm = bool(guardrails.get("allow_external_llm_context", False)) if isinstance(guardrails, dict) else False
    rank = tlp_rank(effective_tlp)
    is_restricted_tier = tier in ("L2", "L3")
    is_open_tier = tier in ("L0", "L1")

    if allow_llm and (is_restricted_tier or rank >= tlp_rank(TLP_GREEN)):
        findings.append(Finding(
            code="ODKN-E012", subcode="POLICY_LLM_CONTEXT_VIOLATION", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=policy_path,
            message=f"allow_external_llm_context must be false for tier {tier!r} / effective TLP {effective_tlp!r}",
        ))
    if (rank >= tlp_rank(TLP_AMBER) and is_open_tier) or (effective_tlp == TLP_CLEAR and is_restricted_tier):
        findings.append(Finding(
            code="ODKN-E012", subcode="POLICY_TIER_TLP_MISMATCH", severity=SEVERITY_ERROR,
            concept_id=c.concept_id, path=policy_path,
            message=f"access_tier_hint {tier!r} contradicts effective TLP {effective_tlp!r}",
        ))

    return findings
