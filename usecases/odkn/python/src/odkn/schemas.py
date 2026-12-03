"""JSON Schema Draft 2020-12 loader for ODKN v0.3 schemas (single source of truth)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_NAMES = (
    "odkn-frontmatter",
    "odkn-access-descriptor",
    "odkn-governance-hint",
    "odkn-manifest",
    "odkn-verify-result",
)


def default_schema_dir() -> Path:
    """Locate usecases/odkn/schema/ relative to this package."""
    # .../usecases/odkn/python/src/odkn/schemas.py -> .../usecases/odkn/schema
    return Path(__file__).resolve().parents[3] / "schema"


@lru_cache(maxsize=16)
def load_validator(schema_path: str) -> Draft202012Validator:
    raw = Path(schema_path).read_text(encoding="utf-8")
    schema_doc: dict[str, Any] = json.loads(raw)
    return Draft202012Validator(schema_doc, format_checker=FormatChecker())


def load_default_validator(name: str, override_path: str = "") -> Draft202012Validator:
    if override_path:
        return load_validator(override_path)
    filename = name if name.endswith(".schema.json") else f"{name}.schema.json"
    path = default_schema_dir() / filename
    return load_validator(str(path))
