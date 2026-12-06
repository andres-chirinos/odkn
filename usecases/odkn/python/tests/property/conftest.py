"""Mechanical guards for tests/property/: Hypothesis gate, zero tmp_path, and in-memory open() guard."""

from __future__ import annotations

import builtins
import importlib.util
import io
import os
import sys
from pathlib import Path
from typing import Any

import pytest

_HAS_HYPOTHESIS = importlib.util.find_spec("hypothesis") is not None

_ALLOWED_STDLIB_OPEN_SUFFIXES = (
    "/linecache.py",
    "/tokenize.py",
    "/_pytest/assertion/rewrite.py",
    "\\linecache.py",
    "\\tokenize.py",
    "\\_pytest\\assertion\\rewrite.py",
)


def pytest_configure(config: pytest.Config) -> None:
    _ = config
    if os.environ.get("ODKN_REQUIRE_HYPOTHESIS") == "1" and not _HAS_HYPOTHESIS:
        raise pytest.UsageError(
            "ODKN_REQUIRE_HYPOTHESIS=1 is set, but 'hypothesis' is not installed. "
            "Install dev extras (`pip install -e '.[dev]'`) to run property-based suites."
        )


def pytest_ignore_collect(collection_path: Path, config: pytest.Config) -> bool:
    _ = (collection_path, config)
    return not _HAS_HYPOTHESIS


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    prop_dir = Path(__file__).resolve().parent
    for item in items:
        if prop_dir in Path(str(item.fspath)).resolve().parents:
            item.add_marker(pytest.mark.property)


def _classify_open_caller() -> str:
    frame = sys._getframe(1)
    saw_hypothesis = False
    while frame is not None:
        filename = frame.f_code.co_filename
        if filename.endswith(_ALLOWED_STDLIB_OPEN_SUFFIXES) or filename.startswith("<frozen importlib"):
            return "stdlib_assert"
        mod_name = str(frame.f_globals.get("__name__") or "")
        if mod_name == "hypothesis" or mod_name.startswith("hypothesis."):
            saw_hypothesis = True
        frame = frame.f_back
    return "hypothesis" if saw_hypothesis else "forbidden"


@pytest.fixture
def tmp_path() -> Path:
    raise pytest.UsageError("tmp_path is forbidden in tests/property/; keep property tests 100% in memory.")


@pytest.fixture
def tmp_path_factory() -> Any:
    raise pytest.UsageError("tmp_path_factory is forbidden in tests/property/; keep property tests 100% in memory.")


@pytest.fixture(autouse=True)
def _guard_property_file_open(monkeypatch: pytest.MonkeyPatch) -> None:
    real_builtin_open = builtins.open
    real_io_open = io.open
    real_path_open = Path.open

    def _guarded_builtin_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        kind = _classify_open_caller()
        if kind == "stdlib_assert":
            return real_builtin_open(file, *args, **kwargs)
        if kind == "hypothesis":
            raise OSError("Hypothesis disk cache disabled in tests/property/")
        raise AssertionError(f"Disk open({file!r}) is forbidden in tests/property/")

    def _guarded_io_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        kind = _classify_open_caller()
        if kind == "stdlib_assert":
            return real_io_open(file, *args, **kwargs)
        if kind == "hypothesis":
            raise OSError("Hypothesis disk cache disabled in tests/property/")
        raise AssertionError(f"io.open({file!r}) is forbidden in tests/property/")

    def _guarded_path_open(self_path: Path, *args: Any, **kwargs: Any) -> Any:
        kind = _classify_open_caller()
        if kind == "stdlib_assert":
            return real_path_open(self_path, *args, **kwargs)
        if kind == "hypothesis":
            raise OSError("Hypothesis disk cache disabled in tests/property/")
        raise AssertionError(f"Path.open({str(self_path)!r}) is forbidden in tests/property/")

    monkeypatch.setattr(builtins, "open", _guarded_builtin_open)
    monkeypatch.setattr(io, "open", _guarded_io_open)
    monkeypatch.setattr(Path, "open", _guarded_path_open)
