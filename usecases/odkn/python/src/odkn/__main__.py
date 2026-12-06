"""Module entrypoint allowing `python3 -m odkn ...`."""

from __future__ import annotations

from .entrypoints.cli import main

if __name__ == "__main__":
    main()
