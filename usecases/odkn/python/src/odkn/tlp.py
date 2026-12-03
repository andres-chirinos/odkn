"""FIRST Traffic Light Protocol (TLP) 2.0 lattice helpers for ODKN v0.3."""

from __future__ import annotations

from typing import Any

TLP_CLEAR = "TLP:CLEAR"
TLP_GREEN = "TLP:GREEN"
TLP_AMBER = "TLP:AMBER"
TLP_AMBER_STRICT = "TLP:AMBER+STRICT"
TLP_RED = "TLP:RED"

_TLP_RANK_TABLE: dict[str, int] = {
    TLP_CLEAR: 1,
    TLP_GREEN: 2,
    TLP_AMBER: 3,
    TLP_AMBER_STRICT: 4,
    TLP_RED: 5,
}


def parse_tlp(raw: str) -> tuple[str, int, bool]:
    """Strictly validate an uppercase FIRST TLP 2.0 label and return (canonical, rank, ok)."""
    rank = _TLP_RANK_TABLE.get(raw, 0)
    if rank == 0:
        return "", 0, False
    return raw, rank, True


def tlp_rank(level: str) -> int:
    """Return FIRST TLP 2.0 lattice rank (1..5), or 0 if unset/invalid."""
    return _TLP_RANK_TABLE.get(level, 0)


def is_restricted_tlp(level: str) -> bool:
    """Return True if level is TLP:AMBER or higher."""
    return tlp_rank(level) >= tlp_rank(TLP_AMBER)


def is_tlp_prefixed(raw: str) -> bool:
    """Return True if tag starts with 'tlp:' (case-insensitive)."""
    return raw.strip().lower().startswith("tlp:")


def extract_tlp_tags(frontmatter: dict[str, Any] | None) -> tuple[list[str], list[str]]:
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


def extract_bundle_tlp_ceiling(idx_frontmatter: dict[str, Any] | None) -> tuple[str, bool]:
    """Return x-odkn.tlp_ceiling from root index.md frontmatter when set."""
    if not idx_frontmatter:
        return "", False
    xodkn = idx_frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return "", False
    raw = xodkn.get("tlp_ceiling")
    if isinstance(raw, str) and raw:
        return raw, True
    return "", False
