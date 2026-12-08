#!/usr/bin/env python3
"""Deterministic live-introspection reference generator for ODKN Python (CLI, MCP, SDK, Ports, Shims)."""

from __future__ import annotations

import argparse
import dataclasses
import difflib
import enum
import inspect
import json
import sys
from pathlib import Path
from typing import Any

PYTHON_PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PYTHON_PKG_ROOT / "src"
DEFAULT_OUTPUT = PYTHON_PKG_ROOT / "API_REFERENCE.md"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import click  # noqa: E402

import odkn  # noqa: E402
import odkn.application as odkn_application  # noqa: E402
import odkn.domain.ports as odkn_ports  # noqa: E402
from odkn.adapters.jsonschema_validator import SCHEMA_NAMES  # noqa: E402
from odkn.domain.memory_bundle import MemoryBundle, OverlayBundle  # noqa: E402
from odkn.domain.okf_rules import PROVIDER_ENTRY_POINT_GROUP  # noqa: E402
from odkn.entrypoints.cli import main as cli_main  # noqa: E402
from odkn.entrypoints.mcp_stdio import (  # noqa: E402
    MCP_CONCEPT_PROFILES_MAX_BYTES,
    MCP_SCHEMA_MARKDOWN_MAX_BYTES,
    MCP_SCHEMA_MARKDOWN_MAX_FIELDS,
    UNIFORM_MCP_ERROR_MESSAGE,
    MCPServer,
)

LEGACY_SHIM_MODULES: tuple[str, ...] = (
    "attestation",
    "cli",
    "client",
    "contracts",
    "crosswalk",
    "mcp_server",
    "models",
    "okf",
    "packager",
    "profiler",
    "providers",
    "schemas",
    "tlp",
    "validator",
    "verifier",
)

MCP_TOOL_CONTRACTS: dict[str, tuple[str, str]] = {
    "list_concepts": (
        "`{}`",
        '`{"concepts": ["<concept_id>", ...]}`',
    ),
    "get_concept": (
        '`{"concept_id": "<id>"}`',
        '`{"report": {...}, "body": "<markdown>", "degraded_layers": {...}, "tlp": "...", "restricted": bool, "allow_external_llm_context": bool}`',
    ),
    "get_trust_report": (
        '`{"concept_id": "<id>"}`',
        "`VerificationReport.to_dict()` (`crypto_verified`, `crypto_tier`, `trust_tier`, `verified_attributions`, `diagnostics`)",
    ),
    "get_access_descriptor": (
        '`{"concept_id": "<id>"}`',
        '`{"descriptor": {...}, "concept_report": {...}, "access_report": {...}}`',
    ),
    "get_governance_hint": (
        '`{"concept_id": "<id>"}`',
        '`{"hint": {...}, "concept_report": {...}, "policy_report": {...}}`',
    ),
    "get_schema_markdown": (
        '`{"concept_id": "<id>"}`',
        '`{"concept_id": "...", "markdown": "## Schema Index...", "derived": true, "signed": false, "truncated": bool, "tlp": "...", "restricted": bool, "allow_external_llm_context": bool}`',
    ),
}


def _first_doc_line(obj: Any) -> str:
    doc = inspect.getdoc(obj) or ""
    if not doc:
        return "—"
    if isinstance(obj, type) and dataclasses.is_dataclass(obj) and doc.startswith(f"{obj.__name__}("):
        return "Dataclass carrier."
    first = doc.strip().splitlines()[0].strip()
    return first.replace("|", "\\|")


def _clean_type_str(ann: Any) -> str:
    if ann is inspect.Parameter.empty:
        return ""
    raw = ann if isinstance(ann, str) else getattr(ann, "__name__", str(ann))
    for prefix in (
        "pathlib._local.",
        "pathlib.",
        "datetime.",
        "typing.",
        "collections.abc.",
        "types.",
        "odkn.domain.models.",
        "odkn.domain.ports.",
        "odkn.domain.value_objects.",
        "odkn.adapters.fs_bundle.",
        "odkn._wiring.",
        "odkn.entrypoints.mcp_stdio.",
    ):
        raw = raw.replace(prefix, "")
    return raw


def _clean_default_str(name: str, val: Any) -> str:
    if (
        val in (sys.stdin, sys.__stdin__)
        or getattr(val, "name", None) == "<stdin>"
        or type(val).__name__ == "DontReadFromInput"
    ):
        return "sys.stdin"
    if val in (sys.stdout, sys.__stdout__) or getattr(val, "name", None) == "<stdout>":
        return "sys.stdout"
    if name == "mode" and isinstance(val, int) and not isinstance(val, bool):
        return oct(val)
    return repr(val)


def _clean_sig_str(obj: Any) -> str:
    try:
        sig = inspect.signature(obj)
    except (TypeError, ValueError):
        return "()"
    parts: list[str] = []
    inserted_kw_star = False
    params = list(sig.parameters.values())
    for idx, p in enumerate(params):
        if p.kind is inspect.Parameter.KEYWORD_ONLY and not inserted_kw_star:
            if not any(prev.kind is inspect.Parameter.VAR_POSITIONAL for prev in params[:idx]):
                parts.append("*")
            inserted_kw_star = True
        piece = p.name
        if p.kind is inspect.Parameter.VAR_POSITIONAL:
            piece = f"*{p.name}"
        elif p.kind is inspect.Parameter.VAR_KEYWORD:
            piece = f"**{p.name}"
        ann_s = _clean_type_str(p.annotation)
        if ann_s:
            piece += f": {ann_s}"
        if p.default is not inspect.Parameter.empty:
            def_s = _clean_default_str(p.name, p.default)
            piece += f" = {def_s}" if ann_s else f"={def_s}"
        parts.append(piece)
        if p.kind is inspect.Parameter.POSITIONAL_ONLY and (
            idx + 1 == len(params) or params[idx + 1].kind is not inspect.Parameter.POSITIONAL_ONLY
        ):
            parts.append("/")
    ret_s = _clean_type_str(sig.return_annotation)
    suffix = f" -> {ret_s}" if ret_s else ""
    return f"({', '.join(parts)}){suffix}"


def _md_escape(val: str) -> str:
    return val.replace("|", "\\|").replace("\n", " ").strip()


def _format_click_type(param_type: click.ParamType) -> str:
    if isinstance(param_type, click.Choice):
        return "choice(" + " \\| ".join(str(c) for c in param_type.choices) + ")"
    if isinstance(param_type, click.types.IntParamType):
        return "integer"
    if isinstance(param_type, click.types.BoolParamType):
        return "boolean"
    if isinstance(param_type, click.types.StringParamType):
        return "text"
    return param_type.name.lower()


def _walk_click_commands(
    cmd: click.Command,
    path_parts: tuple[str, ...],
) -> list[tuple[tuple[str, ...], click.Command]]:
    out: list[tuple[tuple[str, ...], click.Command]] = []
    if isinstance(cmd, click.Group):
        for sub_name in cmd.commands:
            sub_cmd = cmd.commands[sub_name]
            sub_path = (*path_parts, sub_name)
            if isinstance(sub_cmd, click.Group):
                out.extend(_walk_click_commands(sub_cmd, sub_path))
            else:
                out.append((sub_path, sub_cmd))
    else:
        out.append((path_parts, cmd))
    return out


def _render_cli_section() -> list[str]:
    lines: list[str] = [
        "## 1. Command-Line Interface (`odkn` / `python -m odkn`)",
        "",
        "The CLI entrypoint (`odkn = \"odkn.cli:main\"`, also runnable via `python3 -m odkn`) executes 100% offline over bundle directories or portable `.tar.gz`/`.zip` archives.",
        "",
        "> [!NOTE]",
        "> **Encrypted Ed25519 Keys & Exit Codes:** `odkn sign` reads `ODKN_KEY_PASSPHRASE` when unlocking encrypted PKCS#8 PEM keys before falling back to an interactive hidden prompt. Validation and verification commands exit `0` on success, `1` on validation/trust failure, and `2` on CLI usage or unreadable bundle errors.",
        "",
        "### 1.1 Command Summary",
        "",
        "| Command | Mutable Dir Required | JSON Flag | Summary |",
        "| :--- | :---: | :---: | :--- |",
    ]

    leaf_commands = _walk_click_commands(cli_main, ("odkn",))
    mutable_only = {"odkn sign", "odkn schema-index", "odkn profile"}

    for cmd_parts, cmd in leaf_commands:
        full_name = " ".join(cmd_parts)
        has_json = any(isinstance(p, click.Option) and "--json" in p.opts for p in cmd.params)
        req_mut = "Yes" if full_name in mutable_only else "No"
        help_line = _md_escape((cmd.help or "").strip().splitlines()[0] if cmd.help else "")
        lines.append(f"| `{full_name}` | {req_mut} | {'`--json`' if has_json else '—'} | {help_line} |")

    lines.append("")
    lines.append("### 1.2 Detailed Subcommand Reference")
    lines.append("")

    for cmd_parts, cmd in leaf_commands:
        full_name = " ".join(cmd_parts)
        ctx = click.Context(cmd, info_name=full_name, terminal_width=120, max_content_width=120)
        usage_first = ctx.get_usage().splitlines()[0].replace("Usage: ", "").strip()
        help_text = (cmd.help or "").strip()

        lines.append(f"#### `{full_name}`")
        lines.append("")
        if help_text:
            lines.append(help_text)
            lines.append("")
        lines.append("```text")
        lines.append(usage_first)
        lines.append("```")
        lines.append("")

        args = [p for p in cmd.params if isinstance(p, click.Argument)]
        opts = [p for p in cmd.params if isinstance(p, click.Option)]

        if args:
            arg_items = ", ".join(
                f"`{a.human_readable_name}` ({'required' if a.required else 'optional'})" for a in args
            )
            lines.append(f"- **Positional Arguments:** {arg_items}")
            lines.append("")

        if opts:
            lines.append("| Option | Type | Default | Description |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for opt in opts:
                flags = ", ".join(f"`{o}`" for o in [*opt.opts, *opt.secondary_opts])
                if opt.multiple:
                    flags += " *(repeatable)*"
                typ = "flag" if opt.is_flag else _format_click_type(opt.type)
                resolved_default = opt.get_default(ctx)
                if opt.required:
                    default_str = "**required**"
                elif opt.is_flag:
                    default_str = f"`{resolved_default is True}`"
                elif opt.multiple:
                    default_str = "`()`"
                elif resolved_default == "" or resolved_default is None:
                    default_str = "`\"\"`"
                else:
                    default_str = f"`{resolved_default!r}`"
                desc = _md_escape(opt.help or "")
                lines.append(f"| {flags} | `{typ}` | {default_str} | {desc} |")
            lines.append("")

        if full_name == "odkn verify":
            lines.extend(
                [
                    "- **Persistent Worker Protocol (`--stdin`):** Accepts newline-delimited JSON requests (`{\"concept_id\": \"datasets/x\", \"id\": 1}`, `{\"action\": \"all\", \"id\": 2}`, or `{\"action\": \"reload\", \"id\": 3}`) and flushes one JSON response frame per line.",
                    "",
                ]
            )

    return lines


def _render_mcp_section() -> list[str]:
    srv = MCPServer(
        MemoryBundle({"index.md": b"---\nokf_version: '0.3'\ntitle: Ref\n---\n"}),
        allow_default_paths=False,
    )
    init_res = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})["result"]
    tools_list = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]

    lines: list[str] = [
        "## 2. MCP Stdio JSON-RPC 2.0 Interface (`odkn mcp serve` / `MCPServer`)",
        "",
        f"`MCPServer` exposes an offline JSON-RPC 2.0 newline-delimited stdio server (`protocolVersion: \"{init_res['protocolVersion']}\"`, `serverInfo.name: \"{init_res['serverInfo']['name']}\"`) backed by `BundleVerifier`.",
        "",
        "> [!IMPORTANT]",
        f'> **Session-Wide Anti-Oracle Masking:** Whenever `min_trust` is `production` or `regulated`, `bundle_restricted` is `True`, or any concept in the bundle is restricted (`TLP:AMBER`, `TLP:AMBER+STRICT`, `L2`/`L3`, unreadable concept, or corrupted policy), all tool-call failures return the uniform message `"{UNIFORM_MCP_ERROR_MESSAGE}"` (`code: -32000`) so untrusted callers cannot probe restricted concept existence.',
        "",
        "### 2.1 Protocol Methods & Safety Caps",
        "",
        "- **`initialize`:** Returns `protocolVersion`, `serverInfo`, `capabilities.tools`, and `capabilities.experimental.odkn` (`bundle_tlp_ceiling`, `restricted`, `snapshot_valid_end`, plus optional `drift_heartbeat_at` and `drift_git_main_sha`).",
        "- **`tools/list`:** Returns the 6 registered read-only ODKN inspection tools.",
        "- **`tools/call`:** Invokes `params.name` with `params.arguments`; unknown tools return JSON-RPC error `-32601` (`\"unknown tool\"`), and tool/authorization failures return `-32000`.",
        f"- **Bounded Output Caps:** `MCP_CONCEPT_PROFILES_MAX_BYTES = {MCP_CONCEPT_PROFILES_MAX_BYTES:,}` bytes ({MCP_CONCEPT_PROFILES_MAX_BYTES // 1024} KiB profile truncation), `MCP_SCHEMA_MARKDOWN_MAX_BYTES = {MCP_SCHEMA_MARKDOWN_MAX_BYTES:,}` bytes ({MCP_SCHEMA_MARKDOWN_MAX_BYTES // 1024} KiB clean GFM row-boundary cap), and `MCP_SCHEMA_MARKDOWN_MAX_FIELDS = {MCP_SCHEMA_MARKDOWN_MAX_FIELDS}` columns.",
        "",
        "### 2.2 Registered MCP Tools",
        "",
        "| Tool Name | Arguments (`params.arguments`) | Description | Result Payload (`result`) |",
        "| :--- | :--- | :--- | :--- |",
    ]

    for tool in tools_list:
        tname = str(tool["name"])
        tdesc = _md_escape(str(tool["description"]))
        arg_spec, res_spec = MCP_TOOL_CONTRACTS.get(tname, ("`{}`", "`{...}`"))
        lines.append(f"| `{tname}` | {arg_spec} | {tdesc} | {res_spec} |")

    lines.append("")
    return lines


def _render_class_methods(cls: type[Any], method_names: tuple[str, ...]) -> list[str]:
    lines: list[str] = [
        f"#### `{cls.__name__}`",
        "",
        f"{_first_doc_line(cls)}",
        "",
        "```python",
        f"{cls.__name__}{_clean_sig_str(cls.__init__)}",
        "```",
        "",
        "| Method | Signature | Description |",
        "| :--- | :--- | :--- |",
    ]
    for mname in method_names:
        member = getattr(cls, mname)
        lines.append(f"| `{mname}` | `{_md_escape(_clean_sig_str(member))}` | {_first_doc_line(member)} |")
    lines.append("")
    return lines


def _render_sdk_section() -> list[str]:
    all_public = set(odkn.__all__)

    facades = ("ODKNClient", "BundleVerifier", "MCPServer", "BundleFS")
    functions = (
        "validate_bundle_dir",
        "validate_bundle_fs",
        "verify_bundle_fs",
        "validate_crosswalks_and_variables",
        "sign_bundle_layers",
        "sign_concept_ed25519",
        "sign_artifact_ed25519",
        "sign_index_ed25519",
        "sign_snapshot_ed25519",
        "generate_manifest",
        "sync_schema_indexes",
        "profile_bundle_dir",
        "export_catalog_dirs",
        "pack_bundle_tar_gz",
        "open_bundle",
        "walk_concepts",
        "load_node_trust_config",
        "parse_document",
        "resolve_bundle_path",
        "render_schema_markdown",
        "sort_findings",
        "parse_tlp",
        "tlp_rank",
        "is_restricted_tlp",
        "extract_tlp_tags",
        "extract_bundle_tlp_ceiling",
        "default_contract_registry",
        "default_profiler_registry",
    )
    value_objects = (
        "ConceptId",
        "BundleRelPath",
        "Sha256Digest",
        "Timestamp",
        "HalfOpenInterval",
        "SecurityClassification",
    )
    strenums = (
        "MinTrustProfile",
        "SignerRole",
        "AttestationRole",
        "EntityType",
        "CryptoTier",
        "TrustTier",
        "WrapperProvenance",
        "AccessTierHint",
        "AccessKind",
        "DriftStatus",
        "TLPLevel",
        "Severity",
    )
    ports_and_registries_in_root = (
        "ContractSchemaAdapter",
        "ContractAdapterRegistry",
        "DistributionProfiler",
        "ProfilerRegistry",
        "VerificationProvider",
        "ProviderRegistry",
        "LocalPubKeyProvider",
    )
    models_and_errors = (
        "OKFDocument",
        "ConceptEntry",
        "Finding",
        "AttributionResult",
        "VerificationReport",
        "VerifiedConceptView",
        "VerifyConceptResult",
        "BundleVerifyResult",
        "ValidationOptions",
        "VerifyOptions",
        "VerificationContext",
        "ProviderEvidence",
        "NodeProviderOverride",
        "NodeTrustConfig",
        "ContractField",
        "VariableBinding",
        "ProfileResult",
        "CatalogExportOptions",
        "CatalogExportReport",
        "BundleSizeLimitError",
        "ContractParseError",
        "CatalogExportError",
    )
    constants = (
        "ODKN_VERSION",
        "SCHEMA_VERSION",
        "CATALOG_FORMAT_VERSION",
        "ROLE_CONCEPT_SIGNER",
        "ROLE_BUNDLE_MAINTAINER",
        "ROLE_OPS_SIGNER",
        "ROLE_GOVERNANCE_SIGNER",
        "ROLE_CLI_EXECUTOR_SIGNER",
        "TLP_CLEAR",
        "TLP_GREEN",
        "TLP_AMBER",
        "TLP_AMBER_STRICT",
        "TLP_RED",
        "UNIFORM_MCP_ERROR_MESSAGE",
    )

    categorized = (
        set(facades)
        | set(functions)
        | set(value_objects)
        | set(strenums)
        | set(ports_and_registries_in_root)
        | set(models_and_errors)
        | set(constants)
    )
    if categorized != all_public:
        missing = sorted(all_public - categorized)
        extra = sorted(categorized - all_public)
        raise RuntimeError(f"odkn.__all__ categorization drift: missing={missing}, extra={extra}")

    lines: list[str] = [
        f"## 3. Public Python SDK (`import odkn` — {len(odkn.__all__)} Exports)",
        "",
        "Downstream applications should import public types, facades, Value Objects, `StrEnum`s, and wired helper functions directly from `odkn`. Package import attaches `logging.NullHandler()` to the `\"odkn\"` logger and performs zero filesystem or network I/O.",
        "",
        "### 3.1 Driving Facades & Stateful Verifiers",
        "",
    ]

    lines.extend(_render_class_methods(odkn.ODKNClient, ("open", "validate", "create_mcp_server", "export_catalog")))
    lines.extend(
        _render_class_methods(
            odkn.BundleVerifier,
            (
                "reload",
                "can_serve_concept",
                "list_concepts",
                "list_servable_entries",
                "list_all_entries",
                "get_concept_body",
                "read_verified_asset",
                "verify_concept",
                "verify_all",
            ),
        )
    )
    lines.extend(_render_class_methods(odkn.MCPServer, ("handle_request", "serve_stdio")))
    lines.extend(
        _render_class_methods(
            odkn.BundleFS,
            (
                "exists",
                "list_files",
                "sha256_file",
                "read_bytes",
                "read_verified_blob",
                "open_bounded_stream",
            ),
        )
    )

    lines.extend(
        [
            "### 3.2 Wired Bundle Workflows & Helper Functions",
            "",
            "| Function | Signature | Description |",
            "| :--- | :--- | :--- |",
        ]
    )
    for fname in functions:
        fn = getattr(odkn, fname)
        lines.append(f"| `{fname}` | `{_md_escape(_clean_sig_str(fn))}` | {_first_doc_line(fn)} |")
    lines.append("")

    lines.extend(
        [
            "### 3.3 Immutable Domain Value Objects (`6`)",
            "",
            "| Value Object | Constructor / Fields | Key Methods & Properties | Domain Invariant |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for vo_name in value_objects:
        vo_cls = getattr(odkn, vo_name)
        fields_str = ", ".join(f"`{f.name}: {f.type}`" for f in dataclasses.fields(vo_cls))
        pub_members = [
            name
            for name, m in inspect.getmembers(vo_cls)
            if not name.startswith("_") and (inspect.isfunction(m) or inspect.ismethod(m) or isinstance(m, property))
            and name not in {f.name for f in dataclasses.fields(vo_cls)}
        ]
        methods_str = ", ".join(f"`{m}`" for m in pub_members) if pub_members else "—"
        lines.append(f"| `{vo_name}` | {fields_str} | {methods_str} | {_first_doc_line(vo_cls)} |")
    lines.append("")

    lines.extend(
        [
            f"### 3.4 Domain Taxonomies (`{len(strenums)}` `StrEnum`s)",
            "",
            "Every `StrEnum` subclasses `str`, serializes cleanly to YAML/JSON wire strings, and matches normative `GLOSSARY.md` tokens.",
            "",
            "| `StrEnum` | Allowed Members (`NAME = \"value\"`) |",
            "| :--- | :--- |",
        ]
    )
    for ename in strenums:
        ecls = getattr(odkn, ename)
        assert issubclass(ecls, enum.StrEnum)
        members_str = ", ".join(f'`{m.name} = "{str(m)}"`' for m in ecls)
        lines.append(f"| `{ename}` | {members_str} |")
    lines.append("")

    lines.extend(
        [
            "### 3.5 Domain Entities, Reports, Options & Exceptions",
            "",
            "| Symbol | Kind | Fields / Signature | Description |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for mname in (*models_and_errors, *ports_and_registries_in_root):
        obj = getattr(odkn, mname)
        if dataclasses.is_dataclass(obj):
            kind = "dataclass"
            f_spec = ", ".join(f"`{f.name}`" for f in dataclasses.fields(obj))
        elif isinstance(obj, type) and issubclass(obj, Exception):
            kind = "exception"
            f_spec = f"`{obj.__bases__[0].__name__}`"
        elif getattr(obj, "_is_protocol", False):
            kind = "Protocol"
            p_methods = [n for n, v in inspect.getmembers(obj, predicate=inspect.isfunction) if not n.startswith("_")]
            f_spec = ", ".join(f"`{n}()`" for n in p_methods)
        else:
            kind = "class"
            f_spec = f"`{_md_escape(_clean_sig_str(obj.__init__))}`"
        lines.append(f"| `{mname}` | `{kind}` | {f_spec} | {_first_doc_line(obj)} |")
    lines.append("")

    lines.extend(
        [
            "### 3.6 Public Constants",
            "",
            "| Constant | Value |",
            "| :--- | :--- |",
        ]
    )
    for cname in constants:
        cval = getattr(odkn, cname)
        lines.append(f"| `{cname}` | `{str(cval)!r}` |")
    lines.append("")

    return lines


def _render_ports_and_application_section() -> list[str]:
    protocol_names = (
        "ReadableBundlePort",
        "AtomicBundleWriterPort",
        "SnapshotStateStorePort",
        "GitRevisionProbePort",
        "VerificationProvider",
        "ProviderLookupPort",
        "ContractSchemaAdapter",
        "DistributionProfiler",
    )

    lines: list[str] = [
        "## 4. Hexagonal Extension Points (Driven Ports & Pure `application/` Workflows)",
        "",
        "Advanced integrators (custom object-store/OCI bundle readers, HSM/Sigstore verification providers, custom contract standards, or zero-I/O unit test harnesses) can implement the `@runtime_checkable` `Protocol`s in `odkn.domain.ports` and invoke port-injected workflows in `odkn.application`.",
        "",
        "> [!TIP]",
        f'> **External Cryptographic Provider Plugins:** Third-party Python packages can register custom `VerificationProvider` implementations under `[project.entry-points."{PROVIDER_ENTRY_POINT_GROUP}"]`. `ProviderRegistry` loads enabled non-`localpubkey` providers lazily and rejects shadowing of the built-in `"localpubkey"` ID.',
        "",
        "### 4.1 Driven Port `Protocol`s (`odkn.domain.ports`)",
        "",
        "| Protocol | Required Methods & Signatures | Purpose |",
        "| :--- | :--- | :--- |",
    ]

    for pname in protocol_names:
        pcls = getattr(odkn_ports, pname)
        methods = [
            f"`{n}{_clean_sig_str(fn)}`"
            for n, fn in inspect.getmembers(pcls, predicate=inspect.isfunction)
            if not n.startswith("_")
        ]
        lines.append(f"| `{pname}` | {'<br>'.join(_md_escape(m) for m in methods)} | {_first_doc_line(pcls)} |")

    lines.extend(
        [
            "",
            "### 4.2 Pure In-Memory Bundle Adapters (`odkn.domain.memory_bundle`)",
            "",
            "| Class | Constructor | Description |",
            "| :--- | :--- | :--- |",
            f"| `MemoryBundle` | `MemoryBundle{_md_escape(_clean_sig_str(MemoryBundle.__init__))}` | {_first_doc_line(MemoryBundle)} |",
            f"| `OverlayBundle` | `OverlayBundle{_md_escape(_clean_sig_str(OverlayBundle.__init__))}` | {_first_doc_line(OverlayBundle)} |",
            "",
            f"### 4.3 Port-Injected Application Workflows (`odkn.application` — {len(odkn_application.__all__)} Exports)",
            "",
            "| Workflow / Core Class | Signature | Description |",
            "| :--- | :--- | :--- |",
        ]
    )

    for wname in odkn_application.__all__:
        wobj = getattr(odkn_application, wname)
        sig_target = wobj.__init__ if isinstance(wobj, type) else wobj
        lines.append(f"| `{wname}` | `{_md_escape(_clean_sig_str(sig_target))}` | {_first_doc_line(wobj)} |")

    lines.append("")
    return lines


def _render_schemas_and_shims_section() -> list[str]:
    schemas_dir = SRC_DIR / "odkn" / "_schemas"
    active_set = set(SCHEMA_NAMES)

    lines: list[str] = [
        "## 5. Packaged JSON Schemas & Legacy Compatibility Shims",
        "",
        "### 5.1 Packaged JSON Schemas (`odkn._schemas`)",
        "",
        "| Schema File | Validator Key (`load_default_validator`) | `$id` | Title |",
        "| :--- | :--- | :--- | :--- |",
    ]

    for schema_path in sorted(schemas_dir.glob("*.schema.json")):
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        stem = schema_path.name.removesuffix(".schema.json")
        key_cell = f"`{stem}`" if stem in active_set else "*(bundled reference)*"
        sid = _md_escape(str(doc.get("$id") or "—"))
        title = _md_escape(str(doc.get("title") or "—"))
        lines.append(f"| `{schema_path.name}` | {key_cell} | `{sid}` | {title} |")

    lines.extend(
        [
            "",
            "### 5.2 Legacy Flat-Module Shims (`15` Modules)",
            "",
            "All `15` pre-hexagonal `odkn.<module>` paths remain 100% supported (`is`-identical object re-exports, zero `DeprecationWarning`). New code should prefer root `import odkn` or canonical hexagonal subpackages.",
            "",
            "| Legacy Module | Export Count | Re-Exported Symbols (`__all__`) |",
            "| :--- | ---: | :--- |",
        ]
    )

    total_shim_exports = 0
    for shim_name in LEGACY_SHIM_MODULES:
        mod = __import__(f"odkn.{shim_name}", fromlist=["__all__"])
        exported = list(getattr(mod, "__all__", ()))
        total_shim_exports += len(exported)
        sym_list = ", ".join(f"`{s}`" for s in exported)
        lines.append(f"| `odkn.{shim_name}` | {len(exported)} | {sym_list} |")

    lines.extend(
        [
            "",
            f"*Total legacy shim exports verified: **{total_shim_exports}** across **{len(LEGACY_SHIM_MODULES)}** modules.*",
            "",
        ]
    )
    return lines


def generate_reference_markdown() -> str:
    """Introspect CLI, MCP, SDK, Ports, Schemas, and Legacy Shims to render API_REFERENCE.md."""
    header: list[str] = [
        "# ODKN Python Reference (`odkn` CLI, MCP, SDK & Hexagonal Ports)",
        "",
        "> [!NOTE]",
        "> **Auto-Generated Deterministic Reference:** Generated by [`scripts/generate_reference.py`](./scripts/generate_reference.py) via live introspection of `odkn` (`v"
        + odkn.ODKN_VERSION
        + "`, schema `v"
        + odkn.SCHEMA_VERSION
        + "`). Run `PYTHONPATH=src python3 scripts/generate_reference.py` to regenerate or `--check` to verify zero drift.",
        "",
        "## Architecture & Calling Surfaces Overview",
        "",
        "```mermaid",
        "flowchart TD",
        '    UserCLI["CLI Caller (odkn / python -m odkn)"] --> CLI["entrypoints/cli.py"]',
        '    UserMCP["LLM / Agent Host (JSON-RPC stdio)"] --> MCP["entrypoints/mcp_stdio.py (MCPServer)"]',
        '    UserSDK["Python Application (import odkn)"] --> Client["entrypoints/client.py (ODKNClient)"]',
        f'    UserSDK --> Root["odkn.__init__ ({len(odkn.__all__)} Public Exports)"]',
        '    CLI --> Wiring["_wiring.py (Acyclic Composition Root)"]',
        "    MCP --> Wiring",
        "    Client --> Wiring",
        "    Root --> Wiring",
        '    Wiring --> App["application/*_workflow (Pure Use-Case Orchestration)"]',
        '    Wiring --> Adapters["adapters/* (FS, Archives, YAML 1.2, Ed25519, JSON Schema, Locks)"]',
        '    App --> Domain["domain/* (Value Objects, StrEnums, Trust/TLP/Drift/Crosswalk Rules, Ports)"]',
        "    Adapters -. implements .-> Domain",
        "```",
        "",
        "| Surface | Primary Entrypoint | Typical Caller | Network / Online I/O |",
        "| :--- | :--- | :--- | :--- |",
        "| **CLI** | `odkn <command>` / `python3 -m odkn <command>` | CI pipelines, data custodians, shell automation | **Zero** (100% offline) |",
        "| **MCP Stdio** | `odkn mcp serve --bundle <path>` / `MCPServer` | Desktop/CLI AI agents & MCP hosts | **Zero** (100% offline, anti-oracle masked) |",
        "| **Python SDK** | `from odkn import ODKNClient, BundleVerifier, ...` | Downstream Python services, orchestrators, notebooks | **Zero** (100% offline) |",
        "| **Hexagonal Ports** | `odkn.domain.ports` + `odkn.application` | Custom storage/HSM plugins & pure in-memory tests | Caller-controlled via `Protocol`s |",
        "| **Legacy Shims** | `odkn.<flat_module>` (`15` modules, `164` symbols) | Pre-hexagonal v0.3/v0.4 callers | **Zero** (`is`-identical re-exports) |",
        "",
    ]

    sections: list[str] = []
    sections.extend(header)
    sections.extend(_render_cli_section())
    sections.extend(_render_mcp_section())
    sections.extend(_render_sdk_section())
    sections.extend(_render_ports_and_application_section())
    sections.extend(_render_schemas_and_shims_section())
    return "\n".join(sections).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify usecases/odkn/python/API_REFERENCE.md from live odkn introspection."
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Target Markdown path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify target file matches generated output byte-for-byte without writing.",
    )
    args = parser.parse_args(argv)

    rendered = generate_reference_markdown()
    target: Path = args.output

    if args.check:
        if not target.is_file():
            sys.stderr.write(
                f"API reference missing: {target}. Run `PYTHONPATH=src python3 scripts/generate_reference.py`.\n"
            )
            return 1
        existing = target.read_text(encoding="utf-8")
        if existing != rendered:
            diff_lines = list(
                difflib.unified_diff(
                    existing.splitlines(),
                    rendered.splitlines(),
                    fromfile=str(target),
                    tofile="generated",
                    lineterm="",
                )
            )
            preview = "\n".join(diff_lines[:40])
            sys.stderr.write(
                f"API reference out of sync: {target}. Run `PYTHONPATH=src python3 scripts/generate_reference.py`.\n{preview}\n"
            )
            return 1
        return 0

    target.write_text(rendered, encoding="utf-8")
    print(f"Wrote {target} ({len(rendered):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
