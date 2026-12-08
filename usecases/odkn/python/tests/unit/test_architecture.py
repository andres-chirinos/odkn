"""Architectural fitness, pure-stdlib allowlist, Protocol signature, and legacy-shim parity gates."""

from __future__ import annotations

import ast
import importlib
import inspect
from pathlib import Path
from typing import Any

import pytest

PYTHON_ROOT = Path(__file__).resolve().parents[2]
SRC_ODKN = PYTHON_ROOT / "src" / "odkn"
TESTS_ROOT = PYTHON_ROOT / "tests"

PURE_STDLIB_ALLOWLIST: frozenset[str] = frozenset(
    {
        "__future__",
        "base64",
        "binascii",
        "bisect",
        "collections",
        "collections.abc",
        "contextlib",
        "copy",
        "csv",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "functools",
        "hashlib",
        "heapq",
        "io",
        "itertools",
        "json",
        "math",
        "operator",
        "posixpath",
        "re",
        "string",
        "types",
        "typing",
        "unicodedata",
        "urllib.parse",
    }
)

FORBIDDEN_PURE_CALLS: frozenset[str] = frozenset({"open", "__import__", "eval", "exec", "compile"})
FORBIDDEN_IO_ATTRS: frozenset[str] = frozenset({"open", "FileIO"})

BASELINE_68_ALL: tuple[str, ...] = (
    "ODKN_VERSION",
    "ROLE_BUNDLE_MAINTAINER",
    "ROLE_CLI_EXECUTOR_SIGNER",
    "ROLE_CONCEPT_SIGNER",
    "ROLE_GOVERNANCE_SIGNER",
    "ROLE_OPS_SIGNER",
    "SCHEMA_VERSION",
    "TLP_AMBER",
    "TLP_AMBER_STRICT",
    "TLP_CLEAR",
    "TLP_GREEN",
    "TLP_RED",
    "UNIFORM_MCP_ERROR_MESSAGE",
    "AttributionResult",
    "BundleFS",
    "BundleVerifier",
    "BundleVerifyResult",
    "ConceptEntry",
    "ContractAdapterRegistry",
    "ContractField",
    "ContractParseError",
    "ContractSchemaAdapter",
    "DistributionProfiler",
    "Finding",
    "LocalPubKeyProvider",
    "MCPServer",
    "NodeProviderOverride",
    "NodeTrustConfig",
    "ODKNClient",
    "OKFDocument",
    "ProfileResult",
    "ProfilerRegistry",
    "ProviderEvidence",
    "ProviderRegistry",
    "ValidationOptions",
    "VariableBinding",
    "VerificationContext",
    "VerificationProvider",
    "VerificationReport",
    "VerifyConceptResult",
    "VerifyOptions",
    "default_contract_registry",
    "default_profiler_registry",
    "extract_bundle_tlp_ceiling",
    "extract_tlp_tags",
    "generate_manifest",
    "is_restricted_tlp",
    "load_node_trust_config",
    "open_bundle",
    "pack_bundle_tar_gz",
    "parse_document",
    "parse_tlp",
    "profile_bundle_dir",
    "render_schema_markdown",
    "resolve_bundle_path",
    "sign_artifact_ed25519",
    "sign_bundle_layers",
    "sign_concept_ed25519",
    "sign_index_ed25519",
    "sign_snapshot_ed25519",
    "sort_findings",
    "sync_schema_indexes",
    "tlp_rank",
    "validate_bundle_dir",
    "validate_bundle_fs",
    "validate_crosswalks_and_variables",
    "verify_bundle_fs",
    "walk_concepts",
)

NEW_20_DOMAIN_EXPORTS: tuple[str, ...] = (
    "AccessKind",
    "AccessTierHint",
    "AttestationRole",
    "BundleRelPath",
    "BundleSizeLimitError",
    "ConceptId",
    "CryptoTier",
    "DriftStatus",
    "EntityType",
    "HalfOpenInterval",
    "MinTrustProfile",
    "SecurityClassification",
    "Severity",
    "Sha256Digest",
    "SignerRole",
    "TLPLevel",
    "Timestamp",
    "TrustTier",
    "VerifiedConceptView",
    "WrapperProvenance",
)

NEW_5_CATALOG_EXPORTS: tuple[str, ...] = (
    "CATALOG_FORMAT_VERSION",
    "CatalogExportError",
    "CatalogExportOptions",
    "CatalogExportReport",
    "export_catalog_dirs",
)

EXPECTED_93_ALL: frozenset[str] = (
    frozenset(BASELINE_68_ALL) | frozenset(NEW_20_DOMAIN_EXPORTS) | frozenset(NEW_5_CATALOG_EXPORTS)
)

LEGACY_SHIM_MANIFEST: dict[str, tuple[str, ...]] = {
    "attestation": (
        "IN_TOTO_STATEMENT_TYPE",
        "IN_TOTO_PAYLOAD_TYPE",
        "ODKN_PREDICATE_TYPE",
        "CONTROL_PLANE_MAX_BYTES",
        "DEFAULT_SNAPSHOT_TTL_DAYS",
        "sha256_hex",
        "format_rfc3339_utc",
        "ed25519_key_id",
        "load_node_trust_config",
        "sign_concept_ed25519",
        "sign_artifact_ed25519",
        "sign_index_ed25519",
        "sign_snapshot_ed25519",
        "sign_bundle_layers",
        "generate_manifest",
        "VerifyOptions",
        "BundleVerifyResult",
        "verify_bundle_fs",
    ),
    "cli": (
        "main",
        "validate_cmd",
        "verify_cmd",
        "sign_cmd",
        "pack_cmd",
        "trust_group",
        "trust_init_cmd",
        "mcp_group",
        "mcp_serve_cmd",
        "check_crosswalk_cmd",
        "schema_index_cmd",
        "profile_cmd",
    ),
    "client": ("ODKNClient",),
    "contracts": (
        "CONTRACT_MAX_BYTES",
        "CONTRACT_MAX_YAML_NODES",
        "CONTRACT_MAX_YAML_DEPTH",
        "DESCRIPTION_MAX_CHARS",
        "RELATION_PREDICATES",
        "DERIVED_NOTICE_LINE",
        "ContractParseError",
        "parse_contract_bytes",
        "ContractField",
        "VariableBinding",
        "ContractSchemaAdapter",
        "FrictionlessContractAdapter",
        "ODCSContractAdapter",
        "OpenAPIContractAdapter",
        "ContractAdapterRegistry",
        "default_contract_registry",
        "extract_concept_contract_fields",
        "extract_variable_relations",
        "render_schema_markdown",
        "update_variables_index_markdown",
        "resolve_variable_binding_for_contract",
        "sync_schema_indexes",
    ),
    "crosswalk": (
        "REQUIRED_CROSSWALK_COLUMNS",
        "VALID_CARDINALITIES",
        "WEIGHT_TOLERANCE",
        "DEFAULT_CROSSWALK_MAX_ROWS",
        "DEFAULT_CROSSWALK_MAX_BYTES",
        "iter_local_csv_distributions",
        "validate_crosswalk_csv",
        "validate_crosswalks_and_variables",
    ),
    "mcp_server": (
        "UNIFORM_MCP_ERROR_MESSAGE",
        "MCP_CONCEPT_PROFILES_MAX_BYTES",
        "MCP_SCHEMA_MARKDOWN_MAX_BYTES",
        "MCP_SCHEMA_MARKDOWN_MAX_FIELDS",
        "MCPServer",
    ),
    "models": (
        "ODKN_VERSION",
        "SCHEMA_VERSION",
        "SEVERITY_ERROR",
        "SEVERITY_WARNING",
        "SEVERITY_INFO",
        "ROLE_CONCEPT_SIGNER",
        "ROLE_BUNDLE_MAINTAINER",
        "ROLE_OPS_SIGNER",
        "ROLE_GOVERNANCE_SIGNER",
        "ROLE_CLI_EXECUTOR_SIGNER",
        "ATTESTATION_ROLE_CUSTODIAN",
        "ATTESTATION_ROLE_CURATOR",
        "ATTESTATION_ROLE_OBSERVER",
        "WRAPPER_PROVENANCE_OFFICIAL",
        "WRAPPER_PROVENANCE_THIRD_PARTY",
        "Finding",
        "sort_findings",
        "AttributionResult",
        "VerificationReport",
        "VerifyConceptResult",
        "NodeProviderOverride",
        "NodeTrustConfig",
    ),
    "okf": (
        "OKFDocument",
        "ConceptEntry",
        "parse_document",
        "validate_concept_id",
        "resolve_bundle_path",
        "parse_timestamp",
        "BundleFS",
        "is_reserved_nav_path",
        "is_concept_frontmatter",
        "walk_concepts",
        "walk_navigation_files",
    ),
    "packager": (
        "DEFAULT_MAX_TOTAL_BYTES",
        "DEFAULT_MAX_FILES",
        "open_bundle",
        "pack_bundle_tar_gz",
    ),
    "profiler": (
        "DEFAULT_PROFILE_MAX_ROWS",
        "DEFAULT_PROFILE_MAX_BYTES",
        "ProfileResult",
        "DistributionProfiler",
        "CSVDistributionProfiler",
        "ProfilerRegistry",
        "default_profiler_registry",
        "resolve_git_main_sha",
        "profile_bundle_dir",
    ),
    "providers": (
        "LOCALPUBKEY_PROVIDER_ID",
        "PROVIDER_ENTRY_POINT_GROUP",
        "DSSE_MEDIA_TYPE",
        "dsse_pae",
        "VerificationContext",
        "ProviderEvidence",
        "VerificationProvider",
        "LocalPubKeyProvider",
        "ProviderRegistry",
    ),
    "schemas": (
        "SCHEMA_NAMES",
        "default_schema_dir",
        "load_schema_doc",
        "load_validator",
        "load_default_validator",
        "load_def_validator",
    ),
    "tlp": (
        "TLP_CLEAR",
        "TLP_GREEN",
        "TLP_AMBER",
        "TLP_AMBER_STRICT",
        "TLP_RED",
        "parse_tlp",
        "tlp_rank",
        "is_restricted_tlp",
        "is_tlp_prefixed",
        "extract_tlp_tags",
        "extract_bundle_tlp_ceiling",
    ),
    "validator": (
        "REDISTRIBUTABLE_SPDX",
        "RECOMMENDED_SKOS",
        "RECOMMENDED_PROV",
        "DEFAULT_TYPE_CATEGORY",
        "DATA_CONTRACT_PREFIXES",
        "SERVICE_CONTRACT_PREFIXES",
        "DISALLOWED_CURIE_SCHEMES",
        "SENSITIVE_COLS",
        "FORBIDDEN_CLI_SHELL_RE",
        "OCI_DIGEST_RE",
        "FORBIDDEN_CLI_KEYS",
        "HTML_COMMENT_RE",
        "EMAIL_PII_RE",
        "CARD_DIGITS_RE",
        "ValidationOptions",
        "validate_bundle_dir",
        "validate_bundle_fs",
        "scan_ipi",
        "scan_pii",
    ),
    "verifier": (
        "DRIFT_MAX_BYTES",
        "DRIFT_PROFILE_MAX_BYTES",
        "DRIFT_HEARTBEAT_MAX_BYTES",
        "DRIFT_SUMMARY_MAX_CHARS",
        "passes_min_trust",
        "passes_descriptor_min_trust",
        "BundleVerifier",
    ),
}

FLAT_SHIM_NAMES: frozenset[str] = frozenset(LEGACY_SHIM_MANIFEST.keys())


def _resolve_import_from(pkg_parts: list[str], node: ast.ImportFrom) -> str:
    if node.level == 0:
        return node.module or ""
    keep = len(pkg_parts) - (node.level - 1)
    base = pkg_parts[: max(0, keep)]
    if node.module:
        return ".".join([*base, node.module])
    return ".".join(base)


def _collect_type_checking_node_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            test = node.test
            is_tc = (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
                isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            )
            if is_tc:
                for sub in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                    ids.add(id(sub))
    return ids


def _iter_imports(py_file: Path, pkg_parts: list[str]) -> list[tuple[int, str, list[str], bool]]:
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))
    tc_ids = _collect_type_checking_node_ids(tree)
    found: list[tuple[int, str, list[str], bool]] = []
    for node in ast.walk(tree):
        in_tc = id(node) in tc_ids
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name, [], in_tc))
        elif isinstance(node, ast.ImportFrom):
            resolved = _resolve_import_from(pkg_parts, node)
            found.append((node.lineno, resolved, [a.name for a in node.names], in_tc))
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "importlib"
                and node.func.attr == "import_module"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                found.append((node.lineno, node.args[0].value, [], in_tc))
    return found


def _check_pure_calls(py_file: Path) -> list[str]:
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))
    errors: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_PURE_CALLS:
                errors.append(
                    f"{py_file.relative_to(PYTHON_ROOT)}:{node.lineno}: forbidden builtin call '{node.func.id}()' "
                    "in pure layer; inject a port from odkn.domain.ports instead."
                )
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "io"
                and node.func.attr in FORBIDDEN_IO_ATTRS
            ):
                errors.append(
                    f"{py_file.relative_to(PYTHON_ROOT)}:{node.lineno}: forbidden 'io.{node.func.attr}()' "
                    "in pure layer; only io.StringIO and io.BytesIO are permitted."
                )
    return errors


def _is_allowed_pure_stdlib(mod: str, names: list[str], in_tc: bool) -> bool:
    if in_tc and mod in ("pathlib", "os"):
        return True
    if mod in PURE_STDLIB_ALLOWLIST:
        if mod == "io" and any(n in FORBIDDEN_IO_ATTRS for n in names):
            return False
        if mod == "types" and names and any(n != "MappingProxyType" for n in names):
            return False
        return True
    return False


def _module_pkg_parts(py_file: Path) -> list[str]:
    rel = py_file.relative_to(PYTHON_ROOT / "src").with_suffix("")
    return list(rel.parts[:-1])


def _assert_subpackage_import_not_shim(rel_label: str, lineno: int, mod: str, names: list[str]) -> list[str]:
    errs: list[str] = []
    if mod == "odkn":
        errs.append(
            f"{rel_label}:{lineno}: internal module must not import root 'odkn' ({names}); "
            "import from canonical subpackages (odkn.domain.*, etc.) instead."
        )
    for part in FLAT_SHIM_NAMES:
        if mod == f"odkn.{part}" or mod.startswith(f"odkn.{part}."):
            errs.append(
                f"{rel_label}:{lineno}: internal module must not import legacy flat shim '{mod}'; "
                "import from odkn.domain / odkn.application / odkn.adapters / odkn.entrypoints."
            )
    if mod == "odkn" and any(n in FLAT_SHIM_NAMES for n in names):
        errs.append(f"{rel_label}:{lineno}: forbidden flat shim import from odkn: {names}")
    return errs


@pytest.mark.arch
def test_manifest_counts_match_design_contract() -> None:
    assert len(BASELINE_68_ALL) == 68
    assert len(NEW_20_DOMAIN_EXPORTS) == 20
    assert len(NEW_5_CATALOG_EXPORTS) == 5
    assert len(EXPECTED_93_ALL) == 93
    assert sum(len(v) for v in LEGACY_SHIM_MANIFEST.values()) == 164
    assert len(LEGACY_SHIM_MANIFEST) == 15


@pytest.mark.arch
def test_hexagonal_layer_import_and_purity_boundaries() -> None:
    violations: list[str] = []

    # 1. Domain layer
    for py_file in sorted((SRC_ODKN / "domain").rglob("*.py")):
        rel_label = str(py_file.relative_to(PYTHON_ROOT))
        violations.extend(_check_pure_calls(py_file))
        for lineno, mod, names, in_tc in _iter_imports(py_file, _module_pkg_parts(py_file)):
            violations.extend(_assert_subpackage_import_not_shim(rel_label, lineno, mod, names))
            if py_file.name == "models.py" and (mod == "odkn.domain.ports" or ("ports" in names and mod == "odkn.domain")):
                violations.append(f"{rel_label}:{lineno}: domain/models.py must not import domain/ports.py (one-way rule).")
            if mod == "odkn.domain" or mod.startswith("odkn.domain."):
                continue
            if not _is_allowed_pure_stdlib(mod, names, in_tc):
                violations.append(
                    f"{rel_label}:{lineno}: forbidden import '{mod}' ({names}) in odkn.domain. "
                    f"Allowed: odkn.domain.* or pure stdlib allowlist; inject an OS/parser port via odkn.domain.ports."
                )

    # 2. Application layer
    for py_file in sorted((SRC_ODKN / "application").rglob("*.py")):
        rel_label = str(py_file.relative_to(PYTHON_ROOT))
        violations.extend(_check_pure_calls(py_file))
        for lineno, mod, names, in_tc in _iter_imports(py_file, _module_pkg_parts(py_file)):
            violations.extend(_assert_subpackage_import_not_shim(rel_label, lineno, mod, names))
            if mod in ("odkn.domain", "odkn.application") or mod.startswith(("odkn.domain.", "odkn.application.")):
                continue
            if not _is_allowed_pure_stdlib(mod, names, in_tc):
                violations.append(
                    f"{rel_label}:{lineno}: forbidden import '{mod}' ({names}) in odkn.application. "
                    "Allowed: odkn.domain.*, odkn.application.*, and pure stdlib allowlist; inject adapters via ports."
                )

    # 3. Adapters layer
    for py_file in sorted((SRC_ODKN / "adapters").rglob("*.py")):
        rel_label = str(py_file.relative_to(PYTHON_ROOT))
        for lineno, mod, names, _in_tc in _iter_imports(py_file, _module_pkg_parts(py_file)):
            violations.extend(_assert_subpackage_import_not_shim(rel_label, lineno, mod, names))
            if mod.startswith(("odkn.application", "odkn.entrypoints", "odkn._wiring")) or mod == "click":
                violations.append(
                    f"{rel_label}:{lineno}: forbidden upward/CLI import '{mod}' in odkn.adapters. "
                    "Adapters may only depend on odkn.domain.*, odkn.adapters.*, stdlib, pyyaml, jsonschema, cryptography."
                )
            if mod == "fcntl" and py_file.name != "snapshot_state.py":
                violations.append(f"{rel_label}:{lineno}: fcntl is allowed lazily only inside adapters/snapshot_state.py.")

    # 4. Entrypoints layer
    for py_file in sorted((SRC_ODKN / "entrypoints").rglob("*.py")):
        rel_label = str(py_file.relative_to(PYTHON_ROOT))
        for lineno, mod, names, _in_tc in _iter_imports(py_file, _module_pkg_parts(py_file)):
            violations.extend(_assert_subpackage_import_not_shim(rel_label, lineno, mod, names))
            if mod.startswith("odkn.adapters"):
                violations.append(
                    f"{rel_label}:{lineno}: forbidden direct adapter import '{mod}' in odkn.entrypoints; "
                    "route default wiring through odkn._wiring."
                )
            top_pkg = mod.split(".")[0]
            if top_pkg in ("yaml", "jsonschema", "cryptography", "fcntl", "msvcrt"):
                violations.append(
                    f"{rel_label}:{lineno}: forbidden third-party/lock import '{mod}' in odkn.entrypoints; "
                    "delegate parsing/crypto to odkn.adapters via odkn._wiring."
                )
            if top_pkg == "click" and py_file.name != "cli.py":
                violations.append(f"{rel_label}:{lineno}: 'click' is allowed only in odkn/entrypoints/cli.py.")

    # 5. Acyclic downward _wiring.py (active once created in Slice 4)
    wiring_py = SRC_ODKN / "_wiring.py"
    if wiring_py.is_file():
        rel_label = str(wiring_py.relative_to(PYTHON_ROOT))
        for lineno, mod, names, _in_tc in _iter_imports(wiring_py, ["odkn"]):
            violations.extend(_assert_subpackage_import_not_shim(rel_label, lineno, mod, names))
            if mod.startswith("odkn.entrypoints"):
                violations.append(
                    f"{rel_label}:{lineno}: _wiring.py must remain acyclic downward and never import '{mod}'."
                )

    # 6. Converted flat shims (# odkn-legacy-shim marker) and root facade (__init__.py, __main__.py)
    for facade_name in ("__init__.py", "__main__.py"):
        facade_py = SRC_ODKN / facade_name
        if not facade_py.is_file():
            continue
        rel_label = str(facade_py.relative_to(PYTHON_ROOT))
        for lineno, mod, names, _in_tc in _iter_imports(facade_py, ["odkn"]):
            for part in FLAT_SHIM_NAMES:
                if mod == f"odkn.{part}" or mod.startswith(f"odkn.{part}."):
                    violations.append(
                        f"{rel_label}:{lineno}: root facade must import canonical subpackages/_wiring, not flat shim '{mod}'."
                    )

    for shim_name in sorted(FLAT_SHIM_NAMES):
        shim_py = SRC_ODKN / f"{shim_name}.py"
        text = shim_py.read_text(encoding="utf-8")
        if "# odkn-legacy-shim" not in text:
            continue
        rel_label = str(shim_py.relative_to(PYTHON_ROOT))
        for lineno, mod, _names, _in_tc in _iter_imports(shim_py, ["odkn"]):
            top_pkg = mod.split(".")[0]
            if top_pkg in ("fcntl", "msvcrt", "yaml", "jsonschema", "cryptography", "click", "subprocess"):
                violations.append(f"{rel_label}:{lineno}: legacy shim must not import '{mod}'.")

    # 7. Test-partition AST import boundaries (and zero flat tests/test_*.py leftovers)
    flat_legacy_tests = sorted(p.name for p in TESTS_ROOT.glob("test_*.py"))
    if flat_legacy_tests:
        violations.append(f"Legacy flat test files must be migrated into the 5 partitions: {flat_legacy_tests}")

    for part_name in ("unit", "property", "integration", "blackbox", "conformance"):
        part_dir = TESTS_ROOT / part_name
        if not part_dir.is_dir():
            continue
        assert not (part_dir / "__init__.py").exists(), f"{part_dir} must not contain __init__.py"
        for py_file in sorted(part_dir.rglob("*.py")):
            if part_name == "unit" and py_file.name == "test_architecture.py":
                continue
            rel_label = str(py_file.relative_to(PYTHON_ROOT))
            for lineno, mod, names, _in_tc in _iter_imports(py_file, []):
                if not (mod == "odkn" or mod.startswith("odkn.")):
                    continue
                if part_name == "unit":
                    if not mod.startswith(("odkn.domain", "odkn.application")):
                        violations.append(
                            f"{rel_label}:{lineno}: tests/unit/ may only import odkn.domain.* or odkn.application.*, got '{mod}'."
                        )
                elif part_name == "property":
                    if not (mod.startswith("odkn.domain") or mod == "odkn.adapters.yaml_parser"):
                        violations.append(
                            f"{rel_label}:{lineno}: tests/property/ may only import odkn.domain.* or odkn.adapters.yaml_parser, got '{mod}'."
                        )
                elif part_name == "blackbox":
                    if py_file.name == "test_legacy_shims.py":
                        allowed_shims = {"odkn"} | {f"odkn.{s}" for s in FLAT_SHIM_NAMES}
                        if mod not in allowed_shims or (
                            mod == "odkn" and any(n not in EXPECTED_93_ALL and n not in FLAT_SHIM_NAMES for n in names)
                        ):
                            violations.append(
                                f"{rel_label}:{lineno}: test_legacy_shims.py may only import root odkn and the 15 flat shims, got '{mod}' ({names})."
                            )
                    elif py_file.name == "test_cli_commands.py" and mod == "odkn.cli" and set(names) <= {"main"}:
                        continue
                    elif mod != "odkn" or any(n in FLAT_SHIM_NAMES or n.startswith("_") for n in names):
                        violations.append(
                            f"{rel_label}:{lineno}: tests/blackbox/ must import only from root 'odkn', got '{mod}' ({names})."
                        )
                elif part_name == "conformance":
                    if mod != "odkn" or any(n in FLAT_SHIM_NAMES or n.startswith("_") for n in names):
                        violations.append(
                            f"{rel_label}:{lineno}: tests/conformance/ must import only from root 'odkn', got '{mod}' ({names})."
                        )

    assert not violations, "Architectural boundary violations detected:\n" + "\n".join(violations)


def _assert_protocol_signature_compatible(proto_cls: type[Any], impl_cls: type[Any]) -> None:
    for attr_name, proto_member in inspect.getmembers(proto_cls, predicate=inspect.isfunction):
        if attr_name.startswith("_"):
            continue
        assert hasattr(impl_cls, attr_name), f"{impl_cls.__name__} missing Protocol method '{attr_name}'"
        impl_member = getattr(impl_cls, attr_name)
        assert callable(impl_member), f"{impl_cls.__name__}.{attr_name} is not callable"
        proto_sig = inspect.signature(proto_member)
        impl_sig = inspect.signature(impl_member)
        proto_params = [p for k, p in proto_sig.parameters.items() if k != "self"]
        impl_params = [p for k, p in impl_sig.parameters.items() if k != "self"]
        if any(p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD) for p in impl_params):
            continue
        assert len(impl_params) >= len(proto_params), (
            f"{impl_cls.__name__}.{attr_name} has fewer parameters ({impl_sig}) than {proto_cls.__name__}.{attr_name} ({proto_sig})"
        )
        for pp, ip in zip(proto_params, impl_params, strict=False):
            assert pp.name == ip.name, (
                f"{impl_cls.__name__}.{attr_name} parameter name '{ip.name}' != '{pp.name}' on {proto_cls.__name__}"
            )
            if pp.kind == inspect.Parameter.KEYWORD_ONLY:
                assert ip.kind in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            else:
                assert ip.kind == pp.kind
            if pp.default is not inspect.Parameter.empty:
                assert ip.default is not inspect.Parameter.empty, (
                    f"{impl_cls.__name__}.{attr_name} drops default on optional parameter '{pp.name}'"
                )
        for extra in impl_params[len(proto_params) :]:
            assert extra.default is not inspect.Parameter.empty, (
                f"{impl_cls.__name__}.{attr_name} adds required parameter '{extra.name}' absent from {proto_cls.__name__}"
            )


@pytest.mark.arch
def test_protocol_signature_conformance_progressive() -> None:
    ports_file = SRC_ODKN / "domain" / "ports.py"
    if not ports_file.is_file():
        return
    ports = importlib.import_module("odkn.domain.ports")
    memory_bundle = importlib.import_module("odkn.domain.memory_bundle")
    _assert_protocol_signature_compatible(ports.ReadableBundlePort, memory_bundle.MemoryBundle)
    _assert_protocol_signature_compatible(ports.ReadableBundlePort, memory_bundle.OverlayBundle)

    if (SRC_ODKN / "adapters" / "fs_bundle.py").is_file():
        fs_bundle = importlib.import_module("odkn.adapters.fs_bundle")
        crypto_ed = importlib.import_module("odkn.adapters.crypto_ed25519")
        prov_reg = importlib.import_module("odkn.adapters.provider_registry")
        snap_state = importlib.import_module("odkn.adapters.snapshot_state")
        git_probe = importlib.import_module("odkn.adapters.git_probe")
        c_adapters = importlib.import_module("odkn.adapters.contract_adapters")
        csv_prof = importlib.import_module("odkn.adapters.csv_profiler")

        _assert_protocol_signature_compatible(ports.ReadableBundlePort, fs_bundle.BundleFS)
        _assert_protocol_signature_compatible(ports.AtomicBundleWriterPort, fs_bundle.AtomicFileSystemWriter)
        _assert_protocol_signature_compatible(ports.VerificationProvider, crypto_ed.LocalPubKeyProvider)
        _assert_protocol_signature_compatible(ports.ProviderLookupPort, prov_reg.ProviderRegistry)
        _assert_protocol_signature_compatible(ports.SnapshotStateStorePort, snap_state.FileLockSnapshotStateStore)
        _assert_protocol_signature_compatible(ports.GitRevisionProbePort, git_probe.GitSubprocessRevisionProbe)
        for adapter_cls in (
            c_adapters.FrictionlessContractAdapter,
            c_adapters.ODCSContractAdapter,
            c_adapters.OpenAPIContractAdapter,
        ):
            _assert_protocol_signature_compatible(ports.ContractSchemaAdapter, adapter_cls)
        _assert_protocol_signature_compatible(ports.DistributionProfiler, csv_prof.CSVDistributionProfiler)

    fakes_file = TESTS_ROOT / "fakes" / "in_memory_ports.py"
    if fakes_file.is_file():
        fakes = importlib.import_module("tests.fakes.in_memory_ports")
        _assert_protocol_signature_compatible(ports.AtomicBundleWriterPort, fakes.InMemoryBundleWriter)
        _assert_protocol_signature_compatible(ports.SnapshotStateStorePort, fakes.InMemorySnapshotStateStore)
        _assert_protocol_signature_compatible(ports.GitRevisionProbePort, fakes.StaticRevisionProbe)
        _assert_protocol_signature_compatible(ports.ProviderLookupPort, fakes.InMemoryProviderLookup)
        _assert_protocol_signature_compatible(ports.VerificationProvider, fakes.StubVerificationProvider)


@pytest.mark.arch
def test_public_exports_and_legacy_shims_parity_progressive() -> None:
    odkn_pkg = importlib.import_module("odkn")
    current_all = set(getattr(odkn_pkg, "__all__", ()))
    assert set(BASELINE_68_ALL) <= current_all

    all_shimmed = all(
        "# odkn-legacy-shim" in (SRC_ODKN / f"{mod_name}.py").read_text(encoding="utf-8")
        for mod_name in FLAT_SHIM_NAMES
    )
    if all_shimmed:
        assert current_all == EXPECTED_93_ALL, f"odkn.__all__ mismatch: diff={current_all ^ EXPECTED_93_ALL}"

    import tomllib

    pyproj = tomllib.loads((PYTHON_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["version"] == odkn_pkg.ODKN_VERSION
    assert odkn_pkg.SCHEMA_VERSION == "0.3"

    for mod_name, expected_symbols in sorted(LEGACY_SHIM_MANIFEST.items()):
        mod = importlib.import_module(f"odkn.{mod_name}")
        is_shimmed = "# odkn-legacy-shim" in (SRC_ODKN / f"{mod_name}.py").read_text(encoding="utf-8")
        for sym in expected_symbols:
            assert hasattr(mod, sym), f"Legacy module odkn.{mod_name} missing public attribute '{sym}'"
            if sym in current_all:
                assert getattr(mod, sym) is getattr(odkn_pkg, sym), (
                    f"Object identity mismatch: odkn.{mod_name}.{sym} is not odkn.{sym}"
                )
        if is_shimmed:
            public_attrs = {a for a in dir(mod) if not a.startswith("_") and a != "annotations"}
            leaked = public_attrs - set(expected_symbols)
            assert not leaked, (
                f"Legacy shim odkn.{mod_name} leaks unexpected imported attributes: {sorted(leaked)}"
            )
            origin_by_sym: dict[str, str] = {}
            for _lineno, imp_mod, imp_names, _in_tc in _iter_imports(
                SRC_ODKN / f"{mod_name}.py", ["odkn"]
            ):
                if imp_mod.startswith("odkn."):
                    for n in imp_names:
                        origin_by_sym[n] = imp_mod
            for sym in expected_symbols:
                assert sym in origin_by_sym, f"Shim odkn.{mod_name} does not re-export '{sym}' from canonical module"
                origin_mod = importlib.import_module(origin_by_sym[sym])
                assert getattr(mod, sym) is getattr(origin_mod, sym), (
                    f"Object identity mismatch: odkn.{mod_name}.{sym} is not {origin_by_sym[sym]}.{sym}"
                )
