# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.profiler`."""

from __future__ import annotations

from ._wiring import profile_bundle_dir
from .adapters.csv_profiler import CSVDistributionProfiler, default_profiler_registry
from .adapters.git_probe import resolve_git_main_sha
from .domain.drift_rules import DEFAULT_PROFILE_MAX_BYTES, DEFAULT_PROFILE_MAX_ROWS
from .domain.models import ProfileResult
from .domain.ports import DistributionProfiler, ProfilerRegistry

__all__ = [
    "CSVDistributionProfiler",
    "DEFAULT_PROFILE_MAX_BYTES",
    "DEFAULT_PROFILE_MAX_ROWS",
    "DistributionProfiler",
    "ProfileResult",
    "ProfilerRegistry",
    "default_profiler_registry",
    "profile_bundle_dir",
    "resolve_git_main_sha",
]
