"""Pure observed-profile shedding, WGS84 bbox validation, temporal range checks, and drift limits."""

from __future__ import annotations

import copy
import json
from collections.abc import Sequence
from typing import Any

from .okf_rules import parse_timestamp

DRIFT_MAX_BYTES = 256 << 10
DRIFT_PROFILE_MAX_BYTES = 16 << 10
DRIFT_HEARTBEAT_MAX_BYTES = 16 << 10
DRIFT_SUMMARY_MAX_CHARS = 512
MCP_CONCEPT_PROFILES_MAX_BYTES = 32 << 10

DEFAULT_PROFILE_MAX_ROWS = 500_000
DEFAULT_PROFILE_MAX_BYTES = 50 << 20

DRIFT_DIST_ALLOWLIST = (
    "target_ref",
    "target_sha256",
    "probe_sha256",
    "status",
    "http_status",
    "etag",
    "content_length",
    "last_modified",
    "range_probe",
    "observed_profile",
)


def is_valid_wgs84_bbox(bbox: Sequence[Any]) -> bool:
    """Verify RFC 7946 `[west, south, east, north]` bounds and `south <= north`."""
    if len(bbox) != 4 or not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in bbox):
        return False
    west, south, east, north = bbox
    return bool(-180 <= west <= 180 and -180 <= east <= 180 and -90 <= south <= 90 and -90 <= north <= 90 and south <= north)


def is_temporal_order_valid(start_val: Any, end_val: Any) -> bool:
    """Return False when both start and end parse as RFC 3339 timestamps and `start > end`."""
    t_start = parse_timestamp(start_val)
    t_end = parse_timestamp(end_val)
    if t_start is not None and t_end is not None and t_start > t_end:
        return False
    return True


def _shed_observed_profile(profile_obj: dict[str, Any], max_bytes: int = DRIFT_PROFILE_MAX_BYTES) -> dict[str, Any]:
    """Deterministically shed checks[] tail then gap_intervals tail to fit <= 16 KiB."""
    out: dict[str, Any] = json.loads(json.dumps(profile_obj))

    def _size(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, separators=(",", ":")).encode("utf-8"))

    if _size(out) <= max_bytes:
        return out

    checks = out.get("checks")
    if isinstance(checks, list):
        while checks and _size(out) > max_bytes:
            checks.pop()
        if not checks:
            out.pop("checks", None)

    if _size(out) <= max_bytes:
        return out

    gaps = out.get("gap_intervals")
    if isinstance(gaps, list):
        while gaps and _size(out) > max_bytes:
            gaps.pop()
            out["gaps_truncated"] = True
            if not gaps:
                out.pop("gap_intervals", None)

    if _size(out) > max_bytes:
        raise ValueError(f"observed_profile still exceeds {max_bytes} bytes after progressive shedding")
    return out


def truncate_report_profiles(
    report_dict: dict[str, Any],
    max_bytes: int = MCP_CONCEPT_PROFILES_MAX_BYTES,
) -> dict[str, Any]:
    """Enforce aggregate observed_profile byte budget on a copy for MCP get_concept."""
    obs = report_dict.get("observed_attestation")
    if not isinstance(obs, dict) or not isinstance(obs.get("distributions"), list):
        return report_dict
    out = copy.deepcopy(report_dict)
    out_obs = out["observed_attestation"]
    used = 0
    truncated = False
    for dist in out_obs["distributions"]:
        if not isinstance(dist, dict) or dist.get("observed_profile") is None:
            continue
        size = len(json.dumps(dist["observed_profile"], separators=(",", ":")).encode("utf-8"))
        if used + size > max_bytes:
            dist["observed_profile"] = None
            truncated = True
        else:
            used += size
    if truncated:
        out_obs["observed_profiles_truncated"] = True
    return out
