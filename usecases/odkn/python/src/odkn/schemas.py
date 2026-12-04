"""JSON Schema Draft 2020-12 loader for ODKN v0.3 schemas (single source of truth)."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_NAMES = (
    "odkn-frontmatter",
    "odkn-access-descriptor",
    "odkn-governance-hint",
    "odkn-manifest",
    "odkn-verify-result",
    "odkn-attestation",
    "odkn-drift",
    "odkn-provider-cid",
)


def default_schema_dir() -> Path:
    """Locate usecases/odkn/schema/ relative to this package (editable fallback)."""
    # .../usecases/odkn/python/src/odkn/schemas.py -> .../usecases/odkn/schema
    return Path(__file__).resolve().parents[3] / "schema"


@lru_cache(maxsize=32)
def load_schema_doc(name: str) -> dict[str, Any]:
    """Load a packaged ODKN JSON Schema document by logical name or filename."""
    filename = name if name.endswith(".schema.json") else f"{name}.schema.json"
    packaged = resources.files("odkn").joinpath("_schemas").joinpath(filename)
    if packaged.is_file():
        return json.loads(packaged.read_text(encoding="utf-8"))
    fallback = default_schema_dir() / filename
    return json.loads(fallback.read_text(encoding="utf-8"))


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
    """Build a Draft 2020-12 validator targeting a specific `#/$defs/<def_name>` subschema."""
    schema_doc = load_schema_doc(name)
    subschema: dict[str, Any] = {
        "$schema": schema_doc.get("$schema", "https://json-schema.org/draft/2020-12/schema"),
        "$ref": f"#/$defs/{def_name}",
        "$defs": schema_doc.get("$defs", {}),
    }
    return Draft202012Validator(subschema, format_checker=FormatChecker())
