"""OKF v0.3 Markdown + YAML 1.1∩1.2 frontmatter parser and confined bundle walker."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

_YAML11_AMBIGUOUS = {
    "y", "yes", "n", "no", "on", "off", "true", "false",
    "Y", "Yes", "YES", "N", "No", "NO", "On", "ON", "Off", "OFF",
}
_CONCEPT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")


class _StrictYAML12Loader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys and keeps timestamps as strings."""


def _construct_strict_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"duplicate YAML mapping key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


def _construct_timestamp_str(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> str:
    return loader.construct_scalar(node)


_StrictYAML12Loader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_strict_mapping,
)
_StrictYAML12Loader.add_constructor(
    "tag:yaml.org,2002:timestamp",
    _construct_timestamp_str,
)


@dataclass
class OKFDocument:
    frontmatter: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    ambiguous_yaml11_keys: list[str] = field(default_factory=list)


@dataclass
class ConceptEntry:
    concept_id: str
    rel_path: str
    raw: bytes
    doc: OKFDocument


def parse_document(raw: bytes) -> OKFDocument:
    """Parse an OKF v0.3 Markdown document with optional YAML frontmatter."""
    text = raw.decode("utf-8")
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return OKFDocument(frontmatter={}, body=text)

    lines = text.splitlines(keepends=True)
    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx == -1:
        raise ValueError("unterminated YAML frontmatter")

    fm_text = "".join(lines[1:end_idx])
    body = "".join(lines[end_idx + 1 :])

    data = yaml.load(fm_text, Loader=_StrictYAML12Loader)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("YAML frontmatter must be a mapping")

    ambiguous: list[str] = []
    for k in data:
        if isinstance(k, str) and k in _YAML11_AMBIGUOUS:
            ambiguous.append(f"ambiguous YAML 1.1 key {k!r}")

    return OKFDocument(frontmatter=data, body=body, ambiguous_yaml11_keys=ambiguous)


def validate_concept_id(concept_id: str) -> None:
    if not concept_id or ".." in concept_id.split("/") or not _CONCEPT_ID_RE.match(concept_id):
        raise ValueError(f"invalid concept_id {concept_id!r}")


def resolve_bundle_path(concept_rel_path: str, p: str) -> str:
    """Resolve a bundle-local path relative to concept_rel_path without escaping bundle root."""
    if not p or any(ch in p for ch in " \t\r\n\\"):
        raise ValueError("invalid whitespace or backslash in path")
    if p.startswith("/"):
        joined = posixpath.normpath(p.lstrip("/"))
    else:
        base_dir = posixpath.dirname(concept_rel_path)
        joined = posixpath.normpath(posixpath.join(base_dir, p))
    if joined in ("", ".", "..") or joined.startswith("../"):
        raise ValueError("path escapes bundle root")
    return joined


def parse_timestamp(val: Any) -> datetime | None:
    """Parse an ISO-8601 / RFC 3339 timestamp or date into UTC datetime."""
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.astimezone(UTC) if val.tzinfo else val.replace(tzinfo=UTC)
    if isinstance(val, date):
        return datetime(val.year, val.month, val.day, tzinfo=UTC)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
            return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            return None
    return None


class BundleFS:
    """Read-only, root-confined filesystem view over a directory, zip, tar.gz, or in-memory map."""

    def __init__(self, root_dir: Path | None = None, mem_files: dict[str, bytes] | None = None) -> None:
        self._root = root_dir.resolve() if root_dir is not None else None
        self._mem = dict(mem_files) if mem_files is not None else None
        self.is_immutable = self._mem is not None

    def _safe_path(self, rel_path: str) -> Path:
        assert self._root is not None
        clean = posixpath.normpath(rel_path.lstrip("/"))
        if clean in ("", ".", "..") or clean.startswith("../"):
            raise FileNotFoundError(f"path escapes bundle root: {rel_path}")
        candidate = self._root / clean
        resolved = candidate.resolve()
        try:
            resolved.relative_to(self._root)
        except ValueError as exc:
            raise FileNotFoundError(f"symlink escapes bundle root: {rel_path}") from exc
        return resolved

    def exists(self, rel_path: str) -> bool:
        clean = posixpath.normpath(rel_path.lstrip("/"))
        if self._mem is not None:
            return clean in self._mem
        try:
            return self._safe_path(clean).is_file()
        except FileNotFoundError:
            return False

    def read_bytes(self, rel_path: str) -> bytes:
        clean = posixpath.normpath(rel_path.lstrip("/"))
        if self._mem is not None:
            if clean not in self._mem:
                raise FileNotFoundError(clean)
            return self._mem[clean]
        target = self._safe_path(clean)
        if not target.is_file():
            raise FileNotFoundError(clean)
        return target.read_bytes()

    def sha256_file(self, rel_path: str, chunk_size: int = 65536) -> str:
        """Compute lowercase hex SHA-256 of a bundle file via bounded streaming reads."""
        clean = posixpath.normpath(rel_path.lstrip("/"))
        if self._mem is not None:
            if clean not in self._mem:
                raise FileNotFoundError(clean)
            return hashlib.sha256(self._mem[clean]).hexdigest()
        target = self._safe_path(clean)
        if not target.is_file():
            raise FileNotFoundError(clean)
        h = hashlib.sha256()
        with target.open("rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def list_files(self, prefix: str = "") -> list[str]:
        norm_prefix = posixpath.normpath(prefix).lstrip("/") if prefix else ""
        if norm_prefix == ".":
            norm_prefix = ""
        if self._mem is not None:
            files = sorted(self._mem.keys())
        else:
            assert self._root is not None
            files = []
            for p in self._root.rglob("*"):
                if not p.is_file():
                    continue
                try:
                    p.resolve().relative_to(self._root)
                except ValueError:
                    continue
                rel = p.relative_to(self._root).as_posix()
                if rel.startswith(".git/") or "/.git/" in rel:
                    continue
                files.append(rel)
            files.sort()
        if not norm_prefix:
            return files
        return [f for f in files if f == norm_prefix or f.startswith(norm_prefix + "/")]


def is_reserved_nav_path(rel: str, *, allow_typed_subdir_index: bool = False) -> bool:
    """Return True if bundle-relative path is a reserved OKF navigation file (SPEC §3.1/§11.2)."""
    clean = posixpath.normpath(rel.lstrip("/"))
    if clean in ("index.md", "log.md", "README.md"):
        return True
    base = posixpath.basename(clean)
    if base == "log.md":
        return True
    if base == "index.md":
        return not allow_typed_subdir_index
    return False


def is_concept_frontmatter(frontmatter: Mapping[str, Any]) -> bool:
    """Return True if frontmatter declares a non-empty OKF concept `type` (SPEC §3.2)."""
    typ = frontmatter.get("type")
    return isinstance(typ, str) and bool(typ.strip())


def walk_concepts(
    bundle: BundleFS,
    *,
    allow_typed_subdir_index: bool = False,
) -> list[ConceptEntry]:
    """Discover OKF concept .md files, excluding reserved nav files (SPEC §3.1/§11.2) and dotfiles."""
    entries: list[ConceptEntry] = []
    for rel in bundle.list_files():
        if not rel.endswith(".md"):
            continue
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts):
            continue
        if is_reserved_nav_path(rel, allow_typed_subdir_index=allow_typed_subdir_index):
            continue
        raw = bundle.read_bytes(rel)
        doc = parse_document(raw)
        if not is_concept_frontmatter(doc.frontmatter):
            continue
        concept_id = rel[:-3]
        entries.append(ConceptEntry(concept_id=concept_id, rel_path=rel, raw=raw, doc=doc))
    entries.sort(key=lambda e: e.concept_id)
    return entries


def walk_navigation_files(bundle: BundleFS) -> list[str]:
    """Return sorted bundle-relative paths of all **/index.md and **/log.md files excluding dotdirs."""
    nav_files: list[str] = []
    for rel in bundle.list_files():
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts):
            continue
        base = parts[-1]
        if base in ("index.md", "log.md"):
            nav_files.append(rel)
    nav_files.sort()
    return nav_files
