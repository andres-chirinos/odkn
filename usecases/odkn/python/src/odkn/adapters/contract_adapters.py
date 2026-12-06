"""Concrete Frictionless, ODCS, and OpenAPI schema extraction adapters."""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from ..domain.models import SEVERITY_WARNING, ContractField, Finding
from ..domain.okf_rules import resolve_bundle_path
from ..domain.ports import ContractAdapterRegistry, ReadableBundlePort
from ..domain.schema_markdown import CONTRACT_MAX_BYTES
from .yaml_parser import parse_contract_bytes


def _unescape_json_pointer(token: str) -> str:
    return unquote(token).replace("~1", "/").replace("~0", "~")


def _standalone_schema_resource_name(contract_path: str) -> str:
    base = posixpath.basename(contract_path)
    if base.lower().endswith(".schema.json"):
        return base[: -len(".schema.json")]
    return Path(base).stem


def _read_contract_bytes(
    bundle: ReadableBundlePort,
    rel_path: str,
    asset_reader: Callable[[str], bytes] | None,
) -> bytes:
    if asset_reader is not None:
        return asset_reader(rel_path)
    return bundle.read_bytes(rel_path, max_bytes=CONTRACT_MAX_BYTES)


def _infer_temporal_format(raw_type: str, explicit_fmt: str) -> str:
    if explicit_fmt:
        return explicit_fmt
    low = raw_type.lower()
    if low == "date":
        return "date"
    if low in ("datetime", "timestamp", "timestamptz", "date-time"):
        return "date-time"
    return ""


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
        bundle: ReadableBundlePort,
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
                    fields.extend(_extract_frictionless_field_list(contract_path, res_name, schema.get("fields")))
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
                            _extract_frictionless_field_list(contract_path, target_res, ext_parsed.get("fields"))
                        )
        elif isinstance(parsed.get("fields"), list):
            res_name = _standalone_schema_resource_name(contract_path)
            fields.extend(_extract_frictionless_field_list(contract_path, res_name, parsed.get("fields")))
        return fields

    def resolve_fragment(self, fragment: str, fields: Sequence[ContractField]) -> ContractField | None:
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
        if (
            "apiVersion" in parsed
            and parsed.get("kind") == "DataContract"
            and isinstance(parsed.get("schema"), list)
        ):
            return True
        return "apiVersion" in parsed and isinstance(parsed.get("dataset"), list)

    def extract_fields(
        self,
        contract_path: str,
        parsed: Any,
        bundle: ReadableBundlePort,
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
                    lto = prop.get("logicalTypeOptions")
                    explicit_fmt = str(lto.get("format", "")) if isinstance(lto, dict) else ""
                    fmt = _infer_temporal_format(raw_type, explicit_fmt)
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

    def resolve_fragment(self, fragment: str, fields: Sequence[ContractField]) -> ContractField | None:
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
        bundle: ReadableBundlePort,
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
            req_set = {str(r) for r in (schema_obj.get("required") or []) if isinstance(r, str)}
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

    def resolve_fragment(self, fragment: str, fields: Sequence[ContractField]) -> ContractField | None:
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


def default_contract_registry() -> ContractAdapterRegistry:
    """Zero-argument factory returning a new registry with frictionless, odcs, and openapi."""
    reg = ContractAdapterRegistry()
    reg.register(FrictionlessContractAdapter())
    reg.register(ODCSContractAdapter())
    reg.register(OpenAPIContractAdapter())
    return reg
