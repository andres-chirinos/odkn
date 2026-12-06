"""Mechanical guards for tests/blackbox/: auto-mark blackbox and block network sockets."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    bb_dir = Path(__file__).resolve().parent
    for item in items:
        if bb_dir in Path(str(item.fspath)).resolve().parents:
            item.add_marker(pytest.mark.blackbox)


@pytest.fixture(autouse=True)
def _block_network_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def _denied_socket(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("Network sockets are forbidden in ODKN black-box tests")

    monkeypatch.setattr(socket, "socket", _denied_socket)
    monkeypatch.setattr(socket, "create_connection", _denied_socket)
