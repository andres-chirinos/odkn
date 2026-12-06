"""Pure GFM schema table sanitization, rendering, fenced-code-safe splicing, and Variable ref parsing."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping, Sequence
from typing import Any

from .models import DESCRIPTION_MAX_CHARS, ContractField, VariableBinding
from .okf_rules import resolve_bundle_path
from .security import scan_ipi

CONTRACT_MAX_BYTES = 4 << 20
CONTRACT_MAX_YAML_NODES = 10_000
CONTRACT_MAX_YAML_DEPTH = 32

RELATION_PREDICATES = ("dct:conformsTo", "skos:exactMatch", "skos:closeMatch")
DERIVED_NOTICE_LINE = "> _Unsigned derived view synthesized from local data contract._"

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")


def sanitize_cell(text: str) -> str:
    """Sanitize a string for safe inclusion in a Markdown table cell (IPI/Markdown-injection safe)."""
    s = text.replace("\r", " ").replace("\n", " ")
    prev = None
    while prev != s:
        prev = s
        s = s.replace("<!--", "").replace("-->", "")
    s = s.replace("`", "'").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")
    s = s.strip()
    while s.startswith("#"):
        s = s.lstrip("#").strip()
    return s


def extract_variable_relations(frontmatter: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract sorted `predicate -> target` strings from x-odkn.relations[] for schema tables."""
    xodkn = frontmatter.get("x-odkn")
    if not isinstance(xodkn, Mapping):
        return ()
    raw_rels = xodkn.get("relations")
    if not isinstance(raw_rels, list):
        return ()
    out: list[str] = []
    for item in raw_rels:
        if not isinstance(item, Mapping):
            continue
        pred = item.get("predicate")
        if pred not in RELATION_PREDICATES:
            continue
        target = item.get("path") or item.get("ref") or ""
        if not isinstance(target, str) or not target.strip():
            continue
        out.append(f"{pred} -> {target.strip()}")
    return tuple(sorted(set(out)))


def split_variable_resource_ref(concept_rel_path: str, raw_resource: Any) -> tuple[str, str]:
    """Resolve `(contract_rel_path, fragment)` from Variable frontmatter without reading contract bytes."""
    if not isinstance(raw_resource, str) or not raw_resource.strip():
        return "", ""
    raw = raw_resource.strip()
    if raw.startswith(("http://", "https://")) or "#" not in raw:
        return "", ""
    contract_part, fragment = raw.split("#", 1)
    if not contract_part:
        return "", ""
    try:
        contract_rel = resolve_bundle_path(concept_rel_path, contract_part)
    except ValueError:
        return "", ""
    return contract_rel, fragment


def _format_var_link(var_rel_path: str, link_base_dir: str | None) -> str:
    clean = var_rel_path.lstrip("/")
    if link_base_dir is None:
        href = "/" + clean
        label = posixpath.basename(clean)
    else:
        base = link_base_dir.strip("/")
        href = posixpath.relpath(clean, base) if base else clean
        label = posixpath.basename(clean)
    safe_label = sanitize_cell(label).replace("[", "").replace("]", "")
    safe_href = href.replace("(", "%28").replace(")", "%29").replace(" ", "%20")
    return f"[{safe_label}]({safe_href})"


def render_schema_markdown(
    fields: Sequence[ContractField],
    local_variables: Mapping[tuple[str, str], VariableBinding] | None = None,
    *,
    link_base_dir: str | None = None,
    derived_notice: bool = False,
) -> str:
    """Render normalized ContractField rows into a sanitized GFM table under `## Schema Index`."""
    var_map = local_variables or {}
    lines: list[str] = ["## Schema Index", ""]
    if derived_notice:
        lines.append(DERIVED_NOTICE_LINE)
        lines.append("")
    lines.append("| Resource | Column | Type | Local Variable | Relation |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")

    sorted_fields = sorted(fields, key=lambda f: (f.resource, f.field))
    for f in sorted_fields:
        res_cell = f"`{sanitize_cell(f.resource)}`" if f.resource else "—"
        col_cell = f"`{sanitize_cell(f.field)}`"
        type_str = (
            f.raw_type
            if not f.field_format or f.field_format == f.raw_type
            else f"{f.raw_type} ({f.field_format})"
        )
        type_cell = f"`{sanitize_cell(type_str)}`"
        vb = var_map.get((f.resource, f.field))
        if vb is not None:
            var_cell = _format_var_link(vb.rel_path, link_base_dir)
            if vb.relations:
                rel_parts = []
                for rel_str in vb.relations:
                    if " -> " in rel_str:
                        pred, tgt = rel_str.split(" -> ", 1)
                        rel_parts.append(f"`{sanitize_cell(pred)}` -> `{sanitize_cell(tgt)}`")
                    else:
                        rel_parts.append(f"`{sanitize_cell(rel_str)}`")
                rel_cell = "; ".join(rel_parts)
            else:
                rel_cell = "—"
        else:
            var_cell = "—"
            rel_cell = "—"
        lines.append(f"| {res_cell} | {col_cell} | {type_cell} | {var_cell} | {rel_cell} |")

    rendered = "\n".join(lines) + "\n"
    ipi = scan_ipi(rendered)
    if ipi:
        raise ValueError(f"rendered schema markdown failed IPI post-condition: {ipi}")
    return rendered


def update_variables_index_markdown(existing_text: str, rendered_section: str) -> str:
    """Splice only the GFM table block under `## Schema Index`, preserving surrounding prose."""
    if not existing_text.strip():
        return rendered_section

    rendered_lines = rendered_section.strip().splitlines()
    table_lines = [ln for ln in rendered_lines if ln.startswith("|")]

    lines = existing_text.splitlines()
    in_fence = False
    heading_idx: int | None = None

    for idx, ln in enumerate(lines):
        if _FENCE_RE.match(ln):
            in_fence = not in_fence
            continue
        if not in_fence and ln.strip() == "## Schema Index":
            heading_idx = idx
            break

    if heading_idx is None:
        base = existing_text.rstrip("\n")
        return base + "\n\n" + rendered_section

    scan = heading_idx + 1
    while scan < len(lines) and (lines[scan].strip() == "" or lines[scan].strip() == DERIVED_NOTICE_LINE):
        scan += 1

    if scan < len(lines) and lines[scan].lstrip().startswith("|"):
        table_start = scan
        table_end = scan
        while table_end < len(lines) and lines[table_end].lstrip().startswith("|"):
            table_end += 1
        new_lines = lines[:table_start] + table_lines + lines[table_end:]
    else:
        insert_pos = scan if scan > heading_idx + 1 else heading_idx + 1
        prefix_blank = [] if (insert_pos > 0 and lines[insert_pos - 1].strip() == "") else [""]
        suffix_blank = [""] if (insert_pos < len(lines) and lines[insert_pos].strip() != "") else []
        insert_block = prefix_blank + table_lines + suffix_blank
        new_lines = lines[:insert_pos] + insert_block + lines[insert_pos:]

    return "\n".join(new_lines).rstrip("\n") + "\n"


MCP_SCHEMA_MARKDOWN_MAX_BYTES = 32 << 10
MCP_SCHEMA_MARKDOWN_MAX_FIELDS = 500


def cap_schema_markdown_rows(
    markdown: str,
    max_bytes: int = MCP_SCHEMA_MARKDOWN_MAX_BYTES,
) -> tuple[str, bool]:
    """Truncate rendered Markdown strictly on complete GFM table-row boundaries."""
    encoded = markdown.encode("utf-8")
    if len(encoded) <= max_bytes:
        return markdown, False
    lines = markdown.splitlines(keepends=True)
    kept: list[str] = []
    used = 0
    for ln in lines:
        ln_bytes = len(ln.encode("utf-8"))
        if used + ln_bytes > max_bytes:
            break
        kept.append(ln)
        used += ln_bytes
    return "".join(kept), True


__all__ = [
    "CONTRACT_MAX_BYTES",
    "CONTRACT_MAX_YAML_DEPTH",
    "CONTRACT_MAX_YAML_NODES",
    "DERIVED_NOTICE_LINE",
    "DESCRIPTION_MAX_CHARS",
    "MCP_SCHEMA_MARKDOWN_MAX_BYTES",
    "MCP_SCHEMA_MARKDOWN_MAX_FIELDS",
    "RELATION_PREDICATES",
    "cap_schema_markdown_rows",
    "extract_variable_relations",
    "render_schema_markdown",
    "sanitize_cell",
    "split_variable_resource_ref",
    "update_variables_index_markdown",
]
