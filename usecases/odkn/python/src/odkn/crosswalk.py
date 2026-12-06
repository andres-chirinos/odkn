# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.crosswalk`."""

from __future__ import annotations

from ._wiring import (
    iter_local_csv_distributions,
    validate_crosswalk_csv,
    validate_crosswalks_and_variables,
)
from .domain.crosswalk_rules import (
    DEFAULT_CROSSWALK_MAX_BYTES,
    DEFAULT_CROSSWALK_MAX_ROWS,
    REQUIRED_CROSSWALK_COLUMNS,
    VALID_CARDINALITIES,
    WEIGHT_TOLERANCE,
)

__all__ = [
    "DEFAULT_CROSSWALK_MAX_BYTES",
    "DEFAULT_CROSSWALK_MAX_ROWS",
    "REQUIRED_CROSSWALK_COLUMNS",
    "VALID_CARDINALITIES",
    "WEIGHT_TOLERANCE",
    "iter_local_csv_distributions",
    "validate_crosswalk_csv",
    "validate_crosswalks_and_variables",
]
