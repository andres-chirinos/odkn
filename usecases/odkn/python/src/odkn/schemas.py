# odkn-legacy-shim
"""Backward-compatible re-export shim for odkn.schemas."""

from .adapters.jsonschema_validator import (
    SCHEMA_NAMES,
    default_schema_dir,
    load_def_validator,
    load_default_validator,
    load_schema_doc,
    load_validator,
)

__all__ = [
    "SCHEMA_NAMES",
    "default_schema_dir",
    "load_def_validator",
    "load_default_validator",
    "load_schema_doc",
    "load_validator",
]
