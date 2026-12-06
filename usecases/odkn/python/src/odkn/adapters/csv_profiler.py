"""Bounded streaming CSV distribution profiler adapter."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from ..domain.drift_rules import (
    DEFAULT_PROFILE_MAX_BYTES,
    DEFAULT_PROFILE_MAX_ROWS,
    _shed_observed_profile,
)
from ..domain.models import ContractField, ProfileResult
from ..domain.okf_rules import format_rfc3339_utc
from ..domain.ports import ProfilerRegistry, ReadableBundlePort
from ..domain.value_objects import Timestamp

_DATE_ONLY_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


class CSVDistributionProfiler:
    """Built-in bounded streaming CSV profiler consuming ReadableBundlePort.open_bounded_stream."""

    name = "csv"

    def supports(self, media_type: str, path: str) -> bool:
        if media_type.lower().strip() == "text/csv":
            return True
        return path.lower().strip().endswith(".csv")

    def profile(
        self,
        bundle: ReadableBundlePort,
        rel_path: str,
        *,
        fields: Sequence[ContractField],
        max_rows: int = DEFAULT_PROFILE_MAX_ROWS,
        max_bytes: int = DEFAULT_PROFILE_MAX_BYTES,
        now: datetime | None = None,
    ) -> ProfileResult:
        now_dt = now or datetime.now(UTC)
        with bundle.open_bounded_stream(rel_path, max_bytes=max_bytes) as bs:
            raw_bytes = bs.stream.read()
            total_file_size = bs.total_size
            byte_truncated = bs.truncated

        bytes_read = len(raw_bytes)
        target_sha256 = None if byte_truncated else hashlib.sha256(raw_bytes).hexdigest()
        if byte_truncated:
            last_nl = raw_bytes.rfind(b"\n")
            if last_nl >= 0:
                raw_bytes = raw_bytes[: last_nl + 1]

        text = raw_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text, newline=""))
        header = reader.fieldnames or []

        temporal_candidates = [
            f.field
            for f in fields
            if f.field in header
            and (
                f.field_format.lower() in ("date", "date-time")
                or f.raw_type.lower() in ("date", "datetime")
            )
        ]
        unique_temporal_cols = list(dict.fromkeys(temporal_candidates))
        date_col = unique_temporal_cols[0] if len(unique_temporal_cols) == 1 else None

        row_count = 0
        row_truncated = False
        min_dt: datetime | None = None
        max_dt: datetime | None = None
        min_raw: str = ""
        max_raw: str = ""

        for row in reader:
            if row_count >= max_rows:
                row_truncated = True
                break
            row_count += 1
            if date_col is not None:
                raw_val = (row.get(date_col) or "").strip()
                if raw_val:
                    try:
                        parsed_dt = Timestamp.parse(raw_val, allow_naive_utc=True).dt
                    except ValueError:
                        continue
                    norm_str = raw_val if _DATE_ONLY_RE.match(raw_val) else format_rfc3339_utc(parsed_dt)
                    if min_dt is None or parsed_dt < min_dt:
                        min_dt = parsed_dt
                        min_raw = norm_str
                    if max_dt is None or parsed_dt > max_dt:
                        max_dt = parsed_dt
                        max_raw = norm_str

        checks: list[dict[str, Any]] = []
        if row_truncated:
            checks.append(
                {
                    "rule_id": "row-cap-reached",
                    "status": "warn",
                    "severity": "warning",
                    "observed_num": max_rows,
                }
            )
        if byte_truncated:
            checks.append(
                {
                    "rule_id": "byte-cap-reached",
                    "status": "warn",
                    "severity": "warning",
                    "observed_num": bytes_read,
                }
            )

        observed: dict[str, Any] = {
            "profiled_at": format_rfc3339_utc(now_dt),
            "row_count": None if (row_truncated or byte_truncated) else row_count,
            "byte_size": total_file_size,
        }
        if min_dt is not None and max_dt is not None:
            observed["observed_temporal"] = {"start": min_raw, "end": max_raw}
        if checks:
            observed["checks"] = checks

        observed = _shed_observed_profile(observed)
        return ProfileResult(observed_profile=observed, target_sha256=target_sha256)


def default_profiler_registry() -> ProfilerRegistry:
    """Zero-argument factory returning a new registry with the built-in CSV profiler."""
    reg = ProfilerRegistry()
    reg.register(CSVDistributionProfiler())
    return reg


__all__ = [
    "CSVDistributionProfiler",
    "DEFAULT_PROFILE_MAX_BYTES",
    "DEFAULT_PROFILE_MAX_ROWS",
    "default_profiler_registry",
]
