"""Standard-agnostic contract schema extraction IR, adapters, and Markdown renderer."""

from __future__ import annotations

import json
import os
import posixpath
import re
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import unquote

import yaml

from .models import SEVERITY_WARNING, Finding
from .okf import (
    BundleFS,
    ConceptEntry,
    _StrictYAML12Loader,
    resolve_bundle_path,
    walk_concepts,
)
from .validator import scan_ipi

CONTRACT_MAX_BYTES = 4 << 20
CONTRACT_MAX_YAML_NODES = 10_000
CONTRACT_MAX_YAML_DEPTH = 32
DESCRIPTION_MAX_CHARS = 160

RELATION_PREDICATES = ("dct:conformsTo", "skos:exactMatch", "skos:closeMatch")
DERIVED_NOTICE_LINE = "> _Unsigned derived view synthesized from local data contract._"

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_H12_RE = re.compile(r"^#{1,2}\s+")


class ContractParseError(ValueError):
    """Raised when a contract exceeds safety bounds or fails strict YAML 1.2 / JSON parsing."""


class _HardenedContractYAMLLoader(_StrictYAML12Loader):
    """Strict YAML 1.2 loader rejecting aliases, duplicate keys, deep nesting, and huge node counts."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._node_count = 0
        self._depth = 0

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise ContractParseError("YAML aliases are forbidden in data contracts")
        self._node_count += 1
        if self._node_count > CONTRACT_MAX_YAML_NODES:
            raise ContractParseError(
                f"YAML contract exceeds maximum node count ({CONTRACT_MAX_YAML_NODES})"
            )
        self._depth += 1
        if self._depth > CONTRACT_MAX_YAML_DEPTH:
            raise ContractParseError(
                f"YAML contract exceeds maximum nesting depth ({CONTRACT_MAX_YAML_DEPTH})"
            )
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def parse_contract_bytes(raw: bytes, rel_path: str) -> Any:
    """Parse JSON or YAML contract bytes under 4 MiB / strict YAML 1.2 safety bounds."""
    if len(raw) > CONTRACT_MAX_BYTES:
        raise ContractParseError(
            f"contract {rel_path!r} exceeds maximum size ({CONTRACT_MAX_BYTES} bytes)"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractParseError(f"contract {rel_path!r} is not valid UTF-8: {exc}") from exc

    low = rel_path.lower()
    if low.endswith(".json"):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ContractParseError(f"invalid JSON contract {rel_path!r}: {exc}") from exc

    try:
        return yaml.load(text, Loader=_HardenedContractYAMLLoader)
    except ContractParseError:
        raise
    except (yaml.YAMLError, ValueError) as exc:
        raise ContractParseError(f"invalid YAML contract {rel_path!r}: {exc}") from exc


@dataclass(frozen=True)
class ContractField:
    contract_path: str
    resource: str
    field: str
    raw_type: str
    required: bool
    description: str = ""
    field_format: str = ""

    def __post_init__(self) -> None:
        if len(self.description) > DESCRIPTION_MAX_CHARS:
            object.__setattr__(self, "description", self.description[:DESCRIPTION_MAX_CHARS])


@dataclass(frozen=True)
class VariableBinding:
    rel_path: str
    relations: tuple[str, ...] = ()


@runtime_checkable
class ContractSchemaAdapter(Protocol):
    name: str

    def supports(self, standard: str, path: str, parsed: Any) -> bool: ...

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: BundleFS,
        *,
        asset_reader: Callable[[str], bytes] | None = None,
        diagnostics: list[Finding] | None = None,
    ) -> list[ContractField]: ...

    def resolve_fragment(
        self,
        fragment: str,
        fields: list[ContractField],
    ) -> ContractField | None: ...


def _unescape_json_pointer(token: str) -> str:
    return unquote(token).replace("~1", "/").replace("~0", "~")


def _standalone_schema_resource_name(contract_path: str) -> str:
    base = posixpath.basename(contract_path)
    if base.lower().endswith(".schema.json"):
        return base[: -len(".schema.json")]
    return Path(base).stem


def _read_contract_bytes(
    bundle: BundleFS,
    rel_path: str,
    asset_reader: Callable[[str], bytes] | None,
) -> bytes:
    if asset_reader is not None:
        return asset_reader(rel_path)
    return bundle.read_bytes(rel_path)


def _extract_frictionless_field_list(
    contract_path: str,
    resource_name: str,
    field_list: Any,
) -> list[ContractField]:
    out: list[ContractField] = []
    if not isinstance(field_list, list):
        return out
    for item in field_list:
        if not isinstance(item, dict):
            continue
        fname = item.get("name")
        if not isinstance(fname, str) or not fname:
            continue
        raw_type = str(item.get("type") or "any")
        constraints = item.get("constraints")
        required = bool(isinstance(constraints, dict) and constraints.get("required") is True)
        desc = str(item.get("description") or "")
        fmt = str(item.get("format") or "")
        if not fmt and raw_type.lower() in ("date", "datetime"):
            fmt = "date-time" if raw_type.lower() == "datetime" else "date"
        out.append(
            ContractField(
                contract_path=contract_path,
                resource=resource_name,
                field=fname,
                raw_type=raw_type,
                required=required,
                description=desc,
                field_format=fmt,
            )
        )
    return out


class FrictionlessContractAdapter:
    """Built-in adapter for Frictionless Data Package v2 and standalone Table Schema JSON."""

    name = "frictionless"

    def supports(self, standard: str, path: str, parsed: Any) -> bool:
        if not isinstance(parsed, dict):
            return False
        low_std = standard.lower().strip()
        if low_std.startswith(("datapackage/", "tableschema/", "frictionless/")):
            return True
        if isinstance(parsed.get("resources"), list):
            return True
        if path.lower().endswith(".schema.json") and isinstance(parsed.get("fields"), list):
            return True
        return isinstance(parsed.get("fields"), list) and "openapi" not in parsed

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: BundleFS,
        *,
        asset_reader: Callable[[str], bytes] | None = None,
        diagnostics: list[Finding] | None = None,
    ) -> list[ContractField]:
        if not isinstance(parsed, dict):
            return []
        fields: list[ContractField] = []
        if isinstance(parsed.get("resources"), list):
            for res in parsed["resources"]:
                if not isinstance(res, dict):
                    continue
                res_name = str(res.get("name") or "")
                schema = res.get("schema")
                if isinstance(schema, dict):
                    fields.extend(
                        _extract_frictionless_field_list(contract_path, res_name, schema.get("fields"))
                    )
                elif isinstance(schema, str):
                    if schema.startswith(("http://", "https://")):
                        if diagnostics is not None:
                            diagnostics.append(
                                Finding(
                                    code="ODKN-W015",
                                    subcode="CONTRACT_REMOTE_REF_SKIPPED",
                                    severity=SEVERITY_WARNING,
                                    path=contract_path,
                                    message=f"skipped remote external schema ref {schema!r}",
                                )
                            )
                        continue
                    schema_rel = resolve_bundle_path(contract_path, schema)
                    if not schema_rel or not bundle.exists(schema_rel):
                        if diagnostics is not None:
                            diagnostics.append(
                                Finding(
                                    code="ODKN-W015",
                                    subcode="CONTRACT_SCHEMA_REF_MISSING",
                                    severity=SEVERITY_WARNING,
                                    path=contract_path,
                                    message=f"external Frictionless schema {schema!r} not found",
                                )
                            )
                        continue
                    ext_raw = _read_contract_bytes(bundle, schema_rel, asset_reader)
                    ext_parsed = parse_contract_bytes(ext_raw, schema_rel)
                    if isinstance(ext_parsed, dict):
                        target_res = res_name or _standalone_schema_resource_name(schema_rel)
                        fields.extend(
                            _extract_frictionless_field_list(
                                contract_path, target_res, ext_parsed.get("fields")
                            )
                        )
        elif isinstance(parsed.get("fields"), list):
            res_name = _standalone_schema_resource_name(contract_path)
            fields.extend(_extract_frictionless_field_list(contract_path, res_name, parsed.get("fields")))
        return fields

    def resolve_fragment(self, fragment: str, fields: list[ContractField]) -> ContractField | None:
        frag = fragment.lstrip("#").strip()
        if not frag:
            return None
        if frag.startswith("/fields/"):
            target_field = _unescape_json_pointer(frag[len("/fields/") :])
            for f in fields:
                if f.field == target_field:
                    return f
            return None
        if "/" in frag and not frag.startswith("/"):
            res_part, field_part = frag.split("/", 1)
            res_dec = unquote(res_part)
            field_dec = unquote(field_part)
            for f in fields:
                if f.resource == res_dec and f.field == field_dec:
                    return f
            return None
        target_field = unquote(frag.lstrip("/"))
        matches = [f for f in fields if f.field == target_field]
        if len(matches) == 1:
            return matches[0]
        return None


class ODCSContractAdapter:
    """Built-in adapter for Open Data Contract Standard (ODCS) v2 and v3."""

    name = "odcs"

    def supports(self, standard: str, path: str, parsed: Any) -> bool:
        if not isinstance(parsed, dict):
            return False
        if standard.lower().strip().startswith("odcs/"):
            return True
        if "apiVersion" in parsed and parsed.get("kind") == "DataContract" and isinstance(
            parsed.get("schema"), list
        ):
            return True
        return "apiVersion" in parsed and isinstance(parsed.get("dataset"), list)

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: BundleFS,
        *,
        asset_reader: Callable[[str], bytes] | None = None,
        diagnostics: list[Finding] | None = None,
    ) -> list[ContractField]:
        if not isinstance(parsed, dict):
            return []
        fields: list[ContractField] = []
        if isinstance(parsed.get("schema"), list):
            for tbl in parsed["schema"]:
                if not isinstance(tbl, dict):
                    continue
                res_name = str(tbl.get("name") or "")
                props = tbl.get("properties")
                if not isinstance(props, list):
                    continue
                for prop in props:
                    if not isinstance(prop, dict):
                        continue
                    fname = prop.get("name")
                    if not isinstance(fname, str) or not fname:
                        continue
                    raw_type = str(prop.get("logicalType") or prop.get("physicalType") or "any")
                    required = bool(prop.get("required") is True)
                    desc = str(prop.get("description") or "")
                    fmt = _infer_temporal_format(raw_type, str(prop.get("logicalTypeOptions", {}).get("format", "") if isinstance(prop.get("logicalTypeOptions"), dict) else ""))
                    fields.append(
                        ContractField(
                            contract_path=contract_path,
                            resource=res_name,
                            field=fname,
                            raw_type=raw_type,
                            required=required,
                            description=desc,
                            field_format=fmt,
                        )
                    )
        elif isinstance(parsed.get("dataset"), list):
            for tbl in parsed["dataset"]:
                if not isinstance(tbl, dict):
                    continue
                res_name = str(tbl.get("table") or tbl.get("name") or "")
                cols = tbl.get("columns")
                if not isinstance(cols, list):
                    continue
                for col in cols:
                    if not isinstance(col, dict):
                        continue
                    fname = col.get("column") or col.get("name")
                    if not isinstance(fname, str) or not fname:
                        continue
                    raw_type = str(col.get("logicalType") or col.get("physicalType") or "any")
                    required = col.get("isNullable") is False
                    desc = str(col.get("description") or "")
                    fmt = _infer_temporal_format(raw_type, "")
                    fields.append(
                        ContractField(
                            contract_path=contract_path,
                            resource=res_name,
                            field=fname,
                            raw_type=raw_type,
                            required=required,
                            description=desc,
                            field_format=fmt,
                        )
                    )
        return fields

    def resolve_fragment(self, fragment: str, fields: list[ContractField]) -> ContractField | None:
        frag = fragment.lstrip("#").strip()
        if not frag:
            return None
        if frag.startswith("/"):
            parts = [_unescape_json_pointer(p) for p in frag.lstrip("/").split("/")]
            if len(parts) == 4 and parts[0] == "schema" and parts[2] == "properties":
                res_name, field_name = parts[1], parts[3]
            elif len(parts) == 4 and parts[0] == "dataset" and parts[2] == "columns":
                res_name, field_name = parts[1], parts[3]
            else:
                return None
            for f in fields:
                if f.resource == res_name and f.field == field_name:
                    return f
            return None
        if "/" in frag:
            res_part, field_part = frag.split("/", 1)
            res_dec, field_dec = unquote(res_part), unquote(field_part)
            for f in fields:
                if f.resource == res_dec and f.field == field_dec:
                    return f
        return None


def _infer_temporal_format(raw_type: str, explicit_fmt: str) -> str:
    if explicit_fmt:
        return explicit_fmt
    low = raw_type.lower()
    if low in ("date",):
        return "date"
    if low in ("datetime", "timestamp", "timestamptz", "date-time"):
        return "date-time"
    return ""


class OpenAPIContractAdapter:
    """Built-in adapter for OpenAPI 3.x components.schemas."""

    name = "openapi"

    def supports(self, standard: str, path: str, parsed: Any) -> bool:
        if not isinstance(parsed, dict):
            return False
        if standard.lower().strip().startswith("openapi/"):
            return True
        oas = parsed.get("openapi")
        comps = parsed.get("components")
        return (
            isinstance(oas, str)
            and oas.startswith("3.")
            and isinstance(comps, dict)
            and isinstance(comps.get("schemas"), dict)
        )

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: BundleFS,
        *,
        asset_reader: Callable[[str], bytes] | None = None,
        diagnostics: list[Finding] | None = None,
    ) -> list[ContractField]:
        if not isinstance(parsed, dict):
            return []
        comps = parsed.get("components")
        if not isinstance(comps, dict):
            return []
        schemas = comps.get("schemas")
        if not isinstance(schemas, dict):
            return []
        fields: list[ContractField] = []
        for model_name, schema_obj in schemas.items():
            if not isinstance(schema_obj, dict):
                continue
            req_set = {
                str(r) for r in (schema_obj.get("required") or []) if isinstance(r, str)
            }
            props = schema_obj.get("properties")
            if not isinstance(props, dict):
                continue
            for prop_name, prop_obj in props.items():
                if not isinstance(prop_obj, dict):
                    continue
                ref_val = prop_obj.get("$ref")
                if isinstance(ref_val, str) and ref_val.startswith(("http://", "https://")):
                    if diagnostics is not None:
                        diagnostics.append(
                            Finding(
                                code="ODKN-W015",
                                subcode="CONTRACT_REMOTE_REF_SKIPPED",
                                severity=SEVERITY_WARNING,
                                path=contract_path,
                                message=f"skipped remote $ref {ref_val!r} on {model_name}.{prop_name}",
                            )
                        )
                    continue
                raw_type_val = prop_obj.get("type")
                if isinstance(raw_type_val, list):
                    non_null = [str(t) for t in raw_type_val if t != "null"]
                    raw_type = non_null[0] if non_null else "null"
                elif isinstance(raw_type_val, str) and raw_type_val:
                    raw_type = raw_type_val
                elif isinstance(ref_val, str):
                    raw_type = "object"
                else:
                    raw_type = "any"
                fmt = str(prop_obj.get("format") or "")
                desc = str(prop_obj.get("description") or "")
                fields.append(
                    ContractField(
                        contract_path=contract_path,
                        resource=str(model_name),
                        field=str(prop_name),
                        raw_type=raw_type,
                        required=str(prop_name) in req_set,
                        description=desc,
                        field_format=fmt,
                    )
                )
        return fields

    def resolve_fragment(self, fragment: str, fields: list[ContractField]) -> ContractField | None:
        frag = fragment.lstrip("#").strip()
        if not frag:
            return None
        if frag.startswith("/"):
            parts = [_unescape_json_pointer(p) for p in frag.lstrip("/").split("/")]
            if (
                len(parts) == 5
                and parts[0] == "components"
                and parts[1] == "schemas"
                and parts[3] == "properties"
            ):
                res_name, field_name = parts[2], parts[4]
                for f in fields:
                    if f.resource == res_name and f.field == field_name:
                        return f
            return None
        if "/" in frag:
            res_part, field_part = frag.split("/", 1)
            res_dec, field_dec = unquote(res_part), unquote(field_part)
            for f in fields:
                if f.resource == res_dec and f.field == field_dec:
                    return f
        return None


class ContractAdapterRegistry:
    """Registry of pluggable ContractSchemaAdapter instances with non-shadowing guarantees."""

    def __init__(self) -> None:
        self._adapters: dict[str, ContractSchemaAdapter] = {}
        self._order: list[str] = []

    def register(self, adapter: ContractSchemaAdapter) -> None:
        if not isinstance(adapter, ContractSchemaAdapter):
            raise TypeError("adapter must implement ContractSchemaAdapter protocol")
        name = getattr(adapter, "name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("adapter.name must be a non-empty string")
        if name in self._adapters:
            raise ValueError(f"contract adapter {name!r} is already registered")
        self._adapters[name] = adapter
        self._order.append(name)

    def get(self, name: str) -> ContractSchemaAdapter | None:
        return self._adapters.get(name)

    def resolve(self, standard: str, path: str, parsed: Any) -> ContractSchemaAdapter | None:
        for name in self._order:
            adapter = self._adapters[name]
            if adapter.supports(standard, path, parsed):
                return adapter
        return None


def default_contract_registry() -> ContractAdapterRegistry:
    """Zero-argument factory returning a new registry with frictionless, odcs, and openapi."""
    reg = ContractAdapterRegistry()
    reg.register(FrictionlessContractAdapter())
    reg.register(ODCSContractAdapter())
    reg.register(OpenAPIContractAdapter())
    return reg


def _iter_concept_contract_refs(concept: ConceptEntry) -> list[tuple[str, str]]:
    """Return [(path, standard)] from x-odkn.contracts[] and x-odkn.metadata[]."""
    fm = concept.doc.frontmatter
    xodkn = fm.get("x-odkn")
    if not isinstance(xodkn, dict):
        return []
    refs: list[tuple[str, str]] = []
    for section_key in ("metadata", "contracts"):
        raw_items = xodkn.get(section_key)
        items = [raw_items] if isinstance(raw_items, dict) else (raw_items if isinstance(raw_items, list) else [])
        for item in items:
            if not isinstance(item, dict):
                continue
            path_val = item.get("path")
            if not isinstance(path_val, str) or not path_val.strip():
                continue
            std_val = str(item.get("standard") or "")
            refs.append((path_val.strip(), std_val))
    return refs


def extract_concept_contract_fields(
    bundle: BundleFS,
    concept: ConceptEntry,
    registry: ContractAdapterRegistry | None = None,
    *,
    asset_reader: Callable[[str], bytes] | None = None,
) -> tuple[list[ContractField], list[Finding]]:
    """Discover and extract deduplicated ContractField rows for a concept's local contracts."""
    reg = registry or default_contract_registry()
    fields: list[ContractField] = []
    diagnostics: list[Finding] = []
    seen_paths: set[str] = set()
    seen_keys: set[tuple[str, str]] = set()

    for raw_path, standard in _iter_concept_contract_refs(concept):
        if raw_path.startswith(("http://", "https://")):
            continue
        rel = resolve_bundle_path(concept.rel_path, raw_path)
        if not rel or rel in seen_paths:
            continue
        seen_paths.add(rel)
        if not bundle.exists(rel):
            continue
        raw_bytes = _read_contract_bytes(bundle, rel, asset_reader)
        parsed = parse_contract_bytes(raw_bytes, rel)
        adapter = reg.resolve(standard, rel, parsed)
        if adapter is None:
            continue
        extracted = adapter.extract_fields(
            rel,
            parsed,
            bundle,
            asset_reader=asset_reader,
            diagnostics=diagnostics,
        )
        for f in extracted:
            key = (f.resource, f.field)
            if key not in seen_keys:
                seen_keys.add(key)
                fields.append(f)

    fields.sort(key=lambda f: (f.resource, f.field))
    return fields, diagnostics


def _sanitize_cell(text: str) -> str:
    """Sanitize a string for safe inclusion in a Markdown table cell (IPI/Markdown-injection safe)."""
    s = text.replace("\r", " ").replace("\n", " ")
    prev = None
    while prev != s:
        prev = s
        s = s.replace("<!--", "").replace("-->", "")
    s = s.replace("`", "'").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")
    s = s.strip()
    while s.startswith("#"):
        s = s.lstrip("#").strip()
    return s


def extract_variable_relations(frontmatter: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract sorted `predicate -> target` strings from x-odkn.relations[] for schema tables."""
    xodkn = frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return ()
    raw_rels = xodkn.get("relations")
    if not isinstance(raw_rels, list):
        return ()
    out: list[str] = []
    for item in raw_rels:
        if not isinstance(item, dict):
            continue
        pred = item.get("predicate")
        if pred not in RELATION_PREDICATES:
            continue
        target = item.get("path") or item.get("ref") or ""
        if not isinstance(target, str) or not target.strip():
            continue
        out.append(f"{pred} -> {target.strip()}")
    return tuple(sorted(set(out)))


def _format_var_link(var_rel_path: str, link_base_dir: str | None) -> str:
    clean = var_rel_path.lstrip("/")
    if link_base_dir is None:
        href = "/" + clean
        label = posixpath.basename(clean)
    else:
        base = link_base_dir.strip("/")
        href = posixpath.relpath(clean, base) if base else clean
        label = posixpath.basename(clean)
    safe_label = _sanitize_cell(label).replace("[", "").replace("]", "")
    safe_href = href.replace("(", "%28").replace(")", "%29").replace(" ", "%20")
    return f"[{safe_label}]({safe_href})"


def render_schema_markdown(
    fields: Sequence[ContractField],
    local_variables: Mapping[tuple[str, str], VariableBinding] | None = None,
    *,
    link_base_dir: str | None = None,
    derived_notice: bool = False,
) -> str:
    """Render normalized ContractField rows into a sanitized GFM table under `## Schema Index`."""
    var_map = local_variables or {}
    lines: list[str] = ["## Schema Index", ""]
    if derived_notice:
        lines.append(DERIVED_NOTICE_LINE)
        lines.append("")
    lines.append("| Resource | Column | Type | Local Variable | Relation |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")

    sorted_fields = sorted(fields, key=lambda f: (f.resource, f.field))
    for f in sorted_fields:
        res_cell = f"`{_sanitize_cell(f.resource)}`" if f.resource else "—"
        col_cell = f"`{_sanitize_cell(f.field)}`"
        type_str = f.raw_type if not f.field_format or f.field_format == f.raw_type else f"{f.raw_type} ({f.field_format})"
        type_cell = f"`{_sanitize_cell(type_str)}`"
        vb = var_map.get((f.resource, f.field))
        if vb is not None:
            var_cell = _format_var_link(vb.rel_path, link_base_dir)
            if vb.relations:
                rel_parts = []
                for rel_str in vb.relations:
                    if " -> " in rel_str:
                        pred, tgt = rel_str.split(" -> ", 1)
                        rel_parts.append(f"`{_sanitize_cell(pred)}` -> `{_sanitize_cell(tgt)}`")
                    else:
                        rel_parts.append(f"`{_sanitize_cell(rel_str)}`")
                rel_cell = "; ".join(rel_parts)
            else:
                rel_cell = "—"
        else:
            var_cell = "—"
            rel_cell = "—"
        lines.append(f"| {res_cell} | {col_cell} | {type_cell} | {var_cell} | {rel_cell} |")

    rendered = "\n".join(lines) + "\n"
    ipi = scan_ipi(rendered)
    if ipi:
        raise ValueError(f"rendered schema markdown failed IPI post-condition: {ipi}")
    return rendered


def update_variables_index_markdown(existing_text: str, rendered_section: str) -> str:
    """Splice only the GFM table block under `## Schema Index`, preserving surrounding prose."""
    if not existing_text.strip():
        return rendered_section

    rendered_lines = rendered_section.strip().splitlines()
    table_lines = [ln for ln in rendered_lines if ln.startswith("|")]

    lines = existing_text.splitlines()
    in_fence = False
    heading_idx: int | None = None

    for idx, ln in enumerate(lines):
        if _FENCE_RE.match(ln):
            in_fence = not in_fence
            continue
        if not in_fence and ln.strip() == "## Schema Index":
            heading_idx = idx
            break

    if heading_idx is None:
        base = existing_text.rstrip("\n")
        return base + "\n\n" + rendered_section

    # Scan immediately after `## Schema Index` (skipping blank lines) for an existing GFM table.
    scan = heading_idx + 1
    while scan < len(lines) and lines[scan].strip() == "":
        scan += 1

    if scan < len(lines) and lines[scan].lstrip().startswith("|"):
        table_start = scan
        table_end = scan
        while table_end < len(lines) and lines[table_end].lstrip().startswith("|"):
            table_end += 1
        new_lines = lines[:table_start] + table_lines + lines[table_end:]
    else:
        # Heading exists without a table right beneath it; insert table immediately below heading.
        insert_block = [""] + table_lines + ([""] if scan < len(lines) else [])
        new_lines = lines[: heading_idx + 1] + insert_block + lines[scan:]

    return "\n".join(new_lines).rstrip("\n") + "\n"


def _assert_no_symlink_escape(root: Path, rel_path: str) -> Path:
    root_resolved = root.resolve()
    parts = [p for p in posixpath.normpath(rel_path.lstrip("/")).split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"unsafe relative path: {rel_path!r}")
    cur = root_resolved
    for part in parts[:-1]:
        cur = cur / part
        if cur.exists():
            if cur.is_symlink():
                raise ValueError(f"symlink directory rejected: {cur}")
            cur.resolve().relative_to(root_resolved)
    target = cur / parts[-1]
    if target.exists() and target.is_symlink():
        raise ValueError(f"symlink target rejected: {target}")
    return target


def _atomic_write_text(root: Path, rel_path: str, content: str) -> None:
    target = _assert_no_symlink_escape(root, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Re-verify parent after mkdir
    target.parent.resolve().relative_to(root.resolve())
    fd, tmp_name = tempfile.mkstemp(prefix=".odkn-tmp-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def resolve_variable_binding_for_contract(
    bundle: BundleFS,
    var_concept: ConceptEntry,
    registry: ContractAdapterRegistry,
    *,
    contract_cache: dict[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] | None = None,
    asset_reader: Callable[[str], bytes] | None = None,
) -> tuple[str, ContractField | None]:
    """Resolve a Variable concept's local `resource: <contract>#<fragment>` to (contract_rel, ContractField)."""
    res_val = var_concept.doc.frontmatter.get("resource")
    if not isinstance(res_val, str) or not res_val.strip():
        return "", None
    raw = res_val.strip()
    if raw.startswith(("http://", "https://")) or "#" not in raw:
        return "", None
    contract_part, fragment = raw.split("#", 1)
    contract_rel = resolve_bundle_path(var_concept.rel_path, contract_part)
    if not contract_rel or not bundle.exists(contract_rel):
        return contract_rel, None

    if contract_cache is not None and contract_rel in contract_cache:
        adapter, fields = contract_cache[contract_rel]
    else:
        raw_bytes = _read_contract_bytes(bundle, contract_rel, asset_reader)
        parsed = parse_contract_bytes(raw_bytes, contract_rel)
        adapter = registry.resolve("", contract_rel, parsed)
        fields = (
            adapter.extract_fields(contract_rel, parsed, bundle, asset_reader=asset_reader)
            if adapter is not None
            else []
        )
        if contract_cache is not None:
            contract_cache[contract_rel] = (adapter, fields)

    if adapter is None:
        return contract_rel, None
    matched = adapter.resolve_fragment(fragment, fields)
    return contract_rel, matched


def _target_variables_dir_for_variable(var_rel_path: str) -> str:
    parent = posixpath.dirname(var_rel_path)
    if posixpath.basename(parent) == "variables":
        return parent
    return posixpath.join(parent, "variables") if parent else "variables"


def sync_schema_indexes(
    bundle_root: str | Path,
    *,
    check: bool = False,
    stdout_only: bool = False,
    registry: ContractAdapterRegistry | None = None,
) -> dict[str, Any]:
    """Generate, check, or preview `variables/index.md` schema tables across a bundle directory."""
    root = Path(bundle_root)
    if not root.is_dir():
        raise ValueError("schema-index requires a mutable bundle directory (archives are immutable)")

    reg = registry or default_contract_registry()
    bundle = BundleFS(root_dir=root)
    concepts = walk_concepts(bundle)

    contract_cache: dict[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] = {}
    # Group fields & variable bindings by target variables/ directory.
    dir_fields: dict[str, dict[tuple[str, str], ContractField]] = {}
    dir_vars: dict[str, dict[tuple[str, str], VariableBinding]] = {}

    var_concepts = [c for c in concepts if str(c.doc.frontmatter.get("type") or "").lower() == "variable"]
    non_var_concepts = [c for c in concepts if str(c.doc.frontmatter.get("type") or "").lower() != "variable"]

    # Map contract_rel -> target variables dir (if variables already bind to it)
    contract_to_vdir: dict[str, str] = {}
    for vc in var_concepts:
        vdir = _target_variables_dir_for_variable(vc.rel_path)
        contract_rel, matched = resolve_variable_binding_for_contract(
            bundle, vc, reg, contract_cache=contract_cache
        )
        if contract_rel:
            contract_to_vdir.setdefault(contract_rel, vdir)
        if matched is not None:
            dir_vars.setdefault(vdir, {})[(matched.resource, matched.field)] = VariableBinding(
                rel_path=vc.rel_path,
                relations=extract_variable_relations(vc.doc.frontmatter),
            )
            dir_fields.setdefault(vdir, {})[(matched.resource, matched.field)] = matched

    # Also collect all contract fields from Dataset / Classification / Crosswalk concepts.
    for c in non_var_concepts:
        c_fields, _ = extract_concept_contract_fields(bundle, c, reg)
        if not c_fields:
            continue
        # Determine target variables directory:
        # 1) match any variable binding's contract_rel; 2) if bundle already has a single variables/ dir, use it;
        # 3) else root "variables".
        vdir = ""
        for f in c_fields:
            if f.contract_path in contract_to_vdir:
                vdir = contract_to_vdir[f.contract_path]
                break
        if not vdir:
            if len(dir_vars) == 1:
                vdir = next(iter(dir_vars.keys()))
            else:
                vdir = "variables"
        bucket = dir_fields.setdefault(vdir, {})
        for f in c_fields:
            bucket.setdefault((f.resource, f.field), f)

    targets_out: list[dict[str, Any]] = []
    any_stale = False

    for vdir in sorted(dir_fields.keys()):
        target_rel = posixpath.join(vdir, "index.md")
        fields_list = sorted(dir_fields[vdir].values(), key=lambda f: (f.resource, f.field))
        rendered_section = render_schema_markdown(
            fields_list,
            dir_vars.get(vdir, {}),
            link_base_dir=vdir,
            derived_notice=False,
        )
        existing_text = bundle.read_bytes(target_rel).decode("utf-8") if bundle.exists(target_rel) else ""
        updated_text = update_variables_index_markdown(existing_text, rendered_section)
        changed = updated_text != existing_text

        if check:
            status = "stale" if changed else "unchanged"
            if changed:
                any_stale = True
        elif stdout_only:
            status = "stale" if changed else "unchanged"
        else:
            if not existing_text:
                _atomic_write_text(root, target_rel, updated_text)
                status = "created"
            elif changed:
                _atomic_write_text(root, target_rel, updated_text)
                status = "updated"
            else:
                status = "unchanged"

        targets_out.append(
            {
                "path": target_rel,
                "status": status,
                "markdown": rendered_section,
            }
        )

    return {"targets": targets_out, "stale": any_stale}
