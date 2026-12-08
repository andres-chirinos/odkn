"""Port-injected contract field extraction, Variable binding, and Schema Index Markdown workflows."""

from __future__ import annotations

import posixpath
from collections.abc import Callable, MutableMapping, Sequence
from typing import Any

from ..domain.models import (
    BundleSizeLimitError,
    ConceptEntry,
    ContractField,
    ContractParseError,
    Finding,
    VariableBinding,
    VerifiedConceptView,
)
from ..domain.okf_rules import CONTROL_PLANE_MAX_BYTES, resolve_bundle_path
from ..domain.ports import (
    AtomicBundleWriterPort,
    ContractAdapterRegistry,
    ContractParserFn,
    ContractSchemaAdapter,
    FrontmatterParserFn,
    ReadableBundlePort,
)
from ..domain.schema_markdown import (
    CONTRACT_MAX_BYTES,
    extract_variable_relations,
    render_schema_markdown,
    split_variable_resource_ref,
    update_variables_index_markdown,
)
from ..domain.value_objects import SecurityClassification
from .validate_bundle import walk_concepts_workflow


def _iter_concept_contract_refs(concept: ConceptEntry) -> list[tuple[str, str]]:
    """Return [(path, standard)] from x-odkn.metadata[] and x-odkn.contracts[]."""
    fm = concept.doc.frontmatter
    xodkn = fm.get("x-odkn")
    if not isinstance(xodkn, dict):
        return []
    refs: list[tuple[str, str]] = []
    for section_key in ("metadata", "contracts"):
        raw_items = xodkn.get(section_key)
        items = [raw_items] if isinstance(raw_items, dict) else (raw_items if isinstance(raw_items, list) else [])
        for item in items:
            if not isinstance(item, dict):
                continue
            path_val = item.get("path")
            if not isinstance(path_val, str) or not path_val.strip():
                continue
            std_val = str(item.get("standard") or "")
            refs.append((path_val.strip(), std_val))
    return refs


def _read_contract_bytes(
    bundle: ReadableBundlePort,
    rel_path: str,
    asset_reader: Callable[[str], bytes] | None,
) -> bytes:
    if asset_reader is not None:
        return asset_reader(rel_path)
    try:
        return bundle.read_bytes(rel_path, max_bytes=CONTRACT_MAX_BYTES)
    except BundleSizeLimitError as exc:
        raise ContractParseError(str(exc)) from exc


def extract_concept_contract_fields_workflow(
    bundle: ReadableBundlePort,
    concept: ConceptEntry,
    registry: ContractAdapterRegistry,
    *,
    parse_contract_fn: ContractParserFn,
    asset_reader: Callable[[str], bytes] | None = None,
) -> tuple[list[ContractField], list[Finding]]:
    """Discover and extract deduplicated ContractField rows for a concept's local contracts."""
    fields: list[ContractField] = []
    diagnostics: list[Finding] = []
    seen_paths: set[str] = set()
    seen_keys: set[tuple[str, str]] = set()

    for raw_path, standard in _iter_concept_contract_refs(concept):
        if raw_path.startswith(("http://", "https://")):
            continue
        rel = resolve_bundle_path(concept.rel_path, raw_path)
        if not rel or rel in seen_paths:
            continue
        seen_paths.add(rel)
        if not bundle.exists(rel):
            continue
        raw_bytes = _read_contract_bytes(bundle, rel, asset_reader)
        parsed = parse_contract_fn(raw_bytes, rel)
        adapter = registry.resolve(standard, rel, parsed)
        if adapter is None:
            continue
        extracted = adapter.extract_fields(
            rel,
            parsed,
            bundle,
            asset_reader=asset_reader,
            diagnostics=diagnostics,
        )
        for f in extracted:
            key = (f.resource, f.field)
            if key not in seen_keys:
                seen_keys.add(key)
                fields.append(f)

    fields.sort(key=lambda f: (f.resource, f.field))
    return fields, diagnostics


def resolve_variable_binding_workflow(
    bundle: ReadableBundlePort,
    var_concept: ConceptEntry,
    registry: ContractAdapterRegistry,
    *,
    parse_contract_fn: ContractParserFn,
    contract_cache: MutableMapping[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] | None = None,
    asset_reader: Callable[[str], bytes] | None = None,
) -> tuple[str, ContractField | None]:
    """Resolve a Variable concept's local `resource: <contract>#<fragment>` to (contract_rel, ContractField)."""
    contract_rel, fragment = split_variable_resource_ref(
        var_concept.rel_path,
        var_concept.doc.frontmatter.get("resource"),
    )
    if not contract_rel or not bundle.exists(contract_rel):
        return contract_rel, None

    if contract_cache is not None and contract_rel in contract_cache:
        adapter, fields = contract_cache[contract_rel]
    else:
        raw_bytes = _read_contract_bytes(bundle, contract_rel, asset_reader)
        parsed = parse_contract_fn(raw_bytes, contract_rel)
        adapter = registry.resolve("", contract_rel, parsed)
        fields = (
            adapter.extract_fields(contract_rel, parsed, bundle, asset_reader=asset_reader)
            if adapter is not None
            else []
        )
        if contract_cache is not None:
            contract_cache[contract_rel] = (adapter, fields)

    if adapter is None:
        return contract_rel, None
    matched = adapter.resolve_fragment(fragment, fields)
    return contract_rel, matched


def synthesize_concept_schema_markdown_workflow(
    bundle: ReadableBundlePort,
    item: VerifiedConceptView,
    servable_entries: Sequence[VerifiedConceptView],
    registry: ContractAdapterRegistry,
    *,
    parse_contract_fn: ContractParserFn,
    asset_reader: Callable[[str], bytes] | None = None,
    field_cache: MutableMapping[tuple[str, str], tuple[str, list[ContractField]]] | None = None,
    require_verified: bool = False,
    max_fields: int = 500,
    relation_filter: Callable[[str, str], bool] | None = None,
) -> tuple[str, bool, SecurityClassification]:
    """Synthesize derived GFM schema Markdown with content-addressed caching and Variable pre-filtering."""
    raw_fields: list[ContractField] = []
    diagnostics: list[Finding] = []
    seen_paths: set[str] = set()
    seen_keys: set[tuple[str, str]] = set()
    resolved_contracts: dict[str, tuple[str, list[ContractField]]] = {}

    for raw_path, standard in _iter_concept_contract_refs(item.entry):
        if raw_path.startswith(("http://", "https://")):
            continue
        rel = resolve_bundle_path(item.entry.rel_path, raw_path)
        if not rel or rel in seen_paths:
            continue
        seen_paths.add(rel)
        if not bundle.exists(rel):
            continue

        verified_sha = item.verified_hashes.get(rel)
        if require_verified and not verified_sha:
            # Fail-closed via asset_reader when verified hashes are required and missing.
            raw_bytes = _read_contract_bytes(bundle, rel, asset_reader)
            c_sha = bundle.sha256_file(rel).lower()
            parsed = parse_contract_fn(raw_bytes, rel)
            adapter = registry.resolve(standard, rel, parsed)
            if adapter is None:
                continue
            cfields = adapter.extract_fields(
                rel, parsed, bundle, asset_reader=asset_reader, diagnostics=diagnostics
            )
            adapter_name = adapter.name
            if field_cache is not None:
                field_cache[(rel, c_sha)] = (adapter_name, cfields)
        else:
            c_sha = (verified_sha or bundle.sha256_file(rel)).lower()
            if field_cache is not None and (rel, c_sha) in field_cache:
                adapter_name, cfields = field_cache[(rel, c_sha)]
            else:
                raw_bytes = _read_contract_bytes(bundle, rel, asset_reader)
                parsed = parse_contract_fn(raw_bytes, rel)
                adapter = registry.resolve(standard, rel, parsed)
                if adapter is None:
                    continue
                cfields = adapter.extract_fields(
                    rel, parsed, bundle, asset_reader=asset_reader, diagnostics=diagnostics
                )
                adapter_name = adapter.name
                if field_cache is not None:
                    field_cache[(rel, c_sha)] = (adapter_name, cfields)

        resolved_contracts[rel] = (adapter_name, cfields)
        for f in cfields:
            key = (f.resource, f.field)
            if key not in seen_keys:
                seen_keys.add(key)
                raw_fields.append(f)

    raw_fields.sort(key=lambda f: (f.resource, f.field))

    sec = SecurityClassification(
        effective_tlp=item.effective_tlp,
        restricted=item.restricted,
        allow_external_llm_context=item.allow_external_llm_context,
    )
    local_vars: dict[tuple[str, str], VariableBinding] = {}

    if resolved_contracts:
        ordered_entries = sorted(servable_entries, key=lambda v: v.entry.concept_id)
        for vitem in ordered_entries:
            if str(vitem.entry.doc.frontmatter.get("type") or "").strip().lower() != "variable":
                continue
            v_contract_rel, fragment = split_variable_resource_ref(
                vitem.entry.rel_path,
                vitem.entry.doc.frontmatter.get("resource"),
            )
            if not v_contract_rel or v_contract_rel not in resolved_contracts:
                continue
            adapter_name, cfields = resolved_contracts[v_contract_rel]
            adapter = registry.get(adapter_name)
            if adapter is None:
                continue
            matched = adapter.resolve_fragment(fragment, cfields)
            if matched is not None:
                rels = extract_variable_relations(vitem.entry.doc.frontmatter)
                if relation_filter is not None:
                    rels = tuple(r for r in rels if relation_filter(vitem.entry.rel_path, r))
                local_vars[(matched.resource, matched.field)] = VariableBinding(
                    rel_path=vitem.entry.rel_path,
                    relations=rels,
                )
                sec = sec.join(
                    SecurityClassification(
                        effective_tlp=vitem.effective_tlp,
                        restricted=vitem.restricted,
                        allow_external_llm_context=vitem.allow_external_llm_context,
                    )
                )

    truncated = False
    fields_to_render = raw_fields
    if len(fields_to_render) > max_fields:
        fields_to_render = fields_to_render[:max_fields]
        truncated = True

    md = render_schema_markdown(
        fields_to_render,
        local_vars,
        link_base_dir=None,
        derived_notice=True,
    )
    return md, truncated, sec


def _target_variables_dir_for_variable(var_rel_path: str) -> str:
    parent = posixpath.dirname(var_rel_path)
    if posixpath.basename(parent) == "variables":
        return parent
    return posixpath.join(parent, "variables") if parent else "variables"


def sync_schema_indexes_workflow(
    bundle: ReadableBundlePort,
    writer: AtomicBundleWriterPort | None,
    *,
    parse_document_fn: FrontmatterParserFn,
    parse_contract_fn: ContractParserFn,
    registry: ContractAdapterRegistry,
    check: bool = False,
    stdout_only: bool = False,
) -> dict[str, Any]:
    """Generate, check, or preview `variables/index.md` schema tables across a bundle."""
    if bundle.is_immutable:
        raise ValueError("schema-index requires a mutable bundle directory (archives are immutable)")
    if not check and not stdout_only and writer is None:
        raise ValueError("sync_schema_indexes_workflow requires an AtomicBundleWriterPort when writing")

    concepts = walk_concepts_workflow(bundle, parse_document_fn=parse_document_fn)
    contract_cache: dict[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] = {}
    dir_fields: dict[str, dict[tuple[str, str], ContractField]] = {}
    dir_vars: dict[str, dict[tuple[str, str], VariableBinding]] = {}

    var_concepts = [c for c in concepts if str(c.doc.frontmatter.get("type") or "").lower() == "variable"]
    non_var_concepts = [c for c in concepts if str(c.doc.frontmatter.get("type") or "").lower() != "variable"]

    contract_to_vdir: dict[str, str] = {}
    for vc in var_concepts:
        vdir = _target_variables_dir_for_variable(vc.rel_path)
        contract_rel, matched = resolve_variable_binding_workflow(
            bundle,
            vc,
            registry,
            parse_contract_fn=parse_contract_fn,
            contract_cache=contract_cache,
        )
        if contract_rel:
            contract_to_vdir.setdefault(contract_rel, vdir)
        if matched is not None:
            dir_vars.setdefault(vdir, {})[(matched.resource, matched.field)] = VariableBinding(
                rel_path=vc.rel_path,
                relations=extract_variable_relations(vc.doc.frontmatter),
            )
            dir_fields.setdefault(vdir, {})[(matched.resource, matched.field)] = matched

    for c in non_var_concepts:
        c_fields, _ = extract_concept_contract_fields_workflow(
            bundle,
            c,
            registry,
            parse_contract_fn=parse_contract_fn,
        )
        if not c_fields:
            continue
        vdir = ""
        for f in c_fields:
            if f.contract_path in contract_to_vdir:
                vdir = contract_to_vdir[f.contract_path]
                break
        if not vdir:
            vdir = next(iter(dir_vars.keys())) if len(dir_vars) == 1 else "variables"
        bucket = dir_fields.setdefault(vdir, {})
        for f in c_fields:
            bucket.setdefault((f.resource, f.field), f)

    targets_out: list[dict[str, Any]] = []
    any_stale = False

    for vdir in sorted(dir_fields.keys()):
        target_rel = posixpath.join(vdir, "index.md")
        fields_list = sorted(dir_fields[vdir].values(), key=lambda f: (f.resource, f.field))
        rendered_section = render_schema_markdown(
            fields_list,
            dir_vars.get(vdir, {}),
            link_base_dir=vdir,
            derived_notice=False,
        )
        if bundle.exists(target_rel):
            try:
                existing_text = bundle.read_bytes(target_rel, max_bytes=CONTROL_PLANE_MAX_BYTES).decode("utf-8")
            except BundleSizeLimitError as exc:
                raise ValueError(f"{target_rel} exceeds {CONTROL_PLANE_MAX_BYTES} bytes") from exc
        else:
            existing_text = ""

        updated_text = update_variables_index_markdown(existing_text, rendered_section)
        changed = updated_text != existing_text

        if check:
            status = "stale" if changed else "unchanged"
            if changed:
                any_stale = True
        elif stdout_only:
            status = "stale" if changed else "unchanged"
        else:
            assert writer is not None
            if not existing_text:
                writer.write_text_atomic(target_rel, updated_text)
                status = "created"
            elif changed:
                writer.write_text_atomic(target_rel, updated_text)
                status = "updated"
            else:
                status = "unchanged"

        targets_out.append(
            {
                "path": target_rel,
                "status": status,
                "markdown": rendered_section,
            }
        )

    return {"targets": targets_out, "stale": any_stale}
