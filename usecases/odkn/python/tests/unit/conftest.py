"""Mechanical guards for tests/unit/: auto-mark unit, ban tmp_path, and block runtime file opens."""

from __future__ import annotations

import builtins
import io
import sys
from pathlib import Path
from typing import Any

import pytest

_ALLOWED_STDLIB_OPEN_SUFFIXES = (
    "/linecache.py",
    "/tokenize.py",
    "\\linecache.py",
    "\\tokenize.py",
)


def _is_assertion_formatting_call() -> bool:
    frame = sys._getframe(1)
    while frame is not None:
        filename = frame.f_code.co_filename
        if filename.endswith(_ALLOWED_STDLIB_OPEN_SUFFIXES):
            return True
        frame = frame.f_back
    return False


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    unit_dir = Path(__file__).resolve().parent
    for item in items:
        if unit_dir in Path(str(item.fspath)).resolve().parents:
            item.add_marker(pytest.mark.unit)


@pytest.fixture
def tmp_path() -> Path:
    raise pytest.UsageError(
        "tmp_path is forbidden in tests/unit/. Use odkn.domain.memory_bundle.MemoryBundle or move the test to tests/integration/."
    )


@pytest.fixture
def tmp_path_factory() -> Any:
    raise pytest.UsageError(
        "tmp_path_factory is forbidden in tests/unit/. Use MemoryBundle or move the test to tests/integration/."
    )


@pytest.fixture(autouse=True)
def _forbid_unit_file_open(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker("arch") is not None:
        return

    real_builtin_open = builtins.open
    real_io_open = io.open
    real_path_open = Path.open

    def _blocked_builtin_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if _is_assertion_formatting_call():
            return real_builtin_open(file, *args, **kwargs)
        raise AssertionError(
            f"Disk file open({file!r}) is forbidden in tests/unit/; inject a port or MemoryBundle instead."
        )

    def _blocked_io_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if _is_assertion_formatting_call():
            return real_io_open(file, *args, **kwargs)
        raise AssertionError(
            f"io.open({file!r}) is forbidden in tests/unit/; inject a port or MemoryBundle instead."
        )

    def _blocked_path_open(self_path: Path, *args: Any, **kwargs: Any) -> Any:
        if _is_assertion_formatting_call():
            return real_path_open(self_path, *args, **kwargs)
        raise AssertionError(
            f"Path.open({str(self_path)!r}) is forbidden in tests/unit/; inject a port or MemoryBundle instead."
        )

    monkeypatch.setattr(builtins, "open", _blocked_builtin_open)
    monkeypatch.setattr(io, "open", _blocked_io_open)
    monkeypatch.setattr(Path, "open", _blocked_path_open)
