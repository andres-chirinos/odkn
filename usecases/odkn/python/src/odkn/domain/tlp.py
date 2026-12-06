"""FIRST Traffic Light Protocol (TLP) 2.0 lattice helpers for ODKN."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .models import TLPLevel

TLP_CLEAR = TLPLevel.CLEAR
TLP_GREEN = TLPLevel.GREEN
TLP_AMBER = TLPLevel.AMBER
TLP_AMBER_STRICT = TLPLevel.AMBER_STRICT
TLP_RED = TLPLevel.RED

_TLP_RANK_TABLE: dict[str, int] = {
    str(TLP_CLEAR): 1,
    str(TLP_GREEN): 2,
    str(TLP_AMBER): 3,
    str(TLP_AMBER_STRICT): 4,
    str(TLP_RED): 5,
}


def parse_tlp(raw: str) -> tuple[str, int, bool]:
    """Strictly validate an uppercase FIRST TLP 2.0 label and return (canonical, rank, ok)."""
    key = str(raw)
    rank = _TLP_RANK_TABLE.get(key, 0)
    if rank == 0:
        return "", 0, False
    return key, rank, True


def tlp_rank(level: str) -> int:
    """Return FIRST TLP 2.0 lattice rank (1..5), or 0 if unset/invalid."""
    return _TLP_RANK_TABLE.get(str(level), 0)


def is_restricted_tlp(level: str) -> bool:
    """Return True if level is TLP:AMBER or higher."""
    return tlp_rank(level) >= tlp_rank(TLP_AMBER)


def is_tlp_prefixed(raw: str) -> bool:
    """Return True if tag starts with 'tlp:' (case-insensitive)."""
    return str(raw).strip().lower().startswith("tlp:")


def extract_tlp_tags(frontmatter: Mapping[str, Any] | None) -> tuple[list[str], list[str]]:
    """Inspect OKF frontmatter tags (scalar string or list per SPEC.md §11.2)."""
    if not frontmatter:
        return [], []
    raw = frontmatter.get("tags")
    if raw is None:
        return [], []
    items: list[str] = []
    if isinstance(raw, str):
        if raw:
            items.append(raw)
    elif isinstance(raw, list):
        for elem in raw:
            if isinstance(elem, str) and elem:
                items.append(elem)

    valid: list[str] = []
    invalid: list[str] = []
    for tag in items:
        if not is_tlp_prefixed(tag):
            continue
        canon, _, ok = parse_tlp(tag)
        if ok:
            valid.append(canon)
        else:
            invalid.append(tag)
    return valid, invalid


def extract_bundle_tlp_ceiling(idx_frontmatter: Mapping[str, Any] | None) -> tuple[str, bool]:
    """Return x-odkn.tlp_ceiling from root index.md frontmatter when set."""
    if not idx_frontmatter:
        return "", False
    xodkn = idx_frontmatter.get("x-odkn")
    if not isinstance(xodkn, Mapping):
        return "", False
    raw = xodkn.get("tlp_ceiling")
    if isinstance(raw, str) and raw:
        return raw, True
    return "", False
