"""Draft 2020-12 JSON Schema loader anchored to _schemas/ with zero inward odkn imports."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from ..domain.ports import SchemaValidatorFn

SCHEMA_NAMES = (
    "odkn-frontmatter",
    "odkn-access-descriptor",
    "odkn-governance-hint",
    "odkn-manifest",
    "odkn-verify-result",
    "odkn-attestation",
    "odkn-drift",
    "odkn-provider-cid",
    "odkn-catalog-export",
)

_PACKAGED_SCHEMAS_DIR = Path(__file__).resolve().parents[1] / "_schemas"
_MAX_UPWARD_HOPS = 6


def default_schema_dir() -> Path:
    """Locate repository usecases/odkn/schema/ within <= 6 parent hops, else packaged _schemas/."""
    cur = Path(__file__).resolve().parent
    for hop, ancestor in enumerate((cur, *cur.parents)):
        if hop > _MAX_UPWARD_HOPS:
            break
        candidate = ancestor / "schema"
        if (candidate / "odkn-frontmatter.schema.json").is_file():
            return candidate
    return _PACKAGED_SCHEMAS_DIR


@lru_cache(maxsize=32)
def load_schema_doc(name: str) -> dict[str, Any]:
    """Load a packaged ODKN JSON Schema document by logical name or filename."""
    filename = name if name.endswith(".schema.json") else f"{name}.schema.json"
    packaged = _PACKAGED_SCHEMAS_DIR / filename
    if packaged.is_file():
        doc: dict[str, Any] = json.loads(packaged.read_text(encoding="utf-8"))
        return doc
    fallback = default_schema_dir() / filename
    doc_fb: dict[str, Any] = json.loads(fallback.read_text(encoding="utf-8"))
    return doc_fb


@lru_cache(maxsize=32)
def load_validator(schema_path: str) -> Draft202012Validator:
    raw = Path(schema_path).read_text(encoding="utf-8")
    schema_doc: dict[str, Any] = json.loads(raw)
    return Draft202012Validator(schema_doc, format_checker=FormatChecker())


@lru_cache(maxsize=32)
def _load_packaged_validator(name: str) -> Draft202012Validator:
    schema_doc = load_schema_doc(name)
    return Draft202012Validator(schema_doc, format_checker=FormatChecker())


def load_default_validator(name: str, override_path: str = "") -> Draft202012Validator:
    if override_path:
        return load_validator(override_path)
    return _load_packaged_validator(name)


@lru_cache(maxsize=32)
def load_def_validator(name: str, def_name: str) -> Draft202012Validator:
    """Build a Draft 2020-12 validator targeting `#/$defs/<def_name>`."""
    schema_doc = load_schema_doc(name)
    subschema: dict[str, Any] = {
        "$schema": schema_doc.get("$schema", "https://json-schema.org/draft/2020-12/schema"),
        "$ref": f"#/$defs/{def_name}",
        "$defs": schema_doc.get("$defs", {}),
    }
    return Draft202012Validator(subschema, format_checker=FormatChecker())


def make_schema_validator_fn(validator: Draft202012Validator) -> SchemaValidatorFn:
    """Wrap a Draft202012Validator into a deterministic SchemaValidatorFn returning first error or None."""

    def _validate(instance: Any) -> str | None:
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
        if not errors:
            return None
        return str(errors[0].message)

    return _validate
