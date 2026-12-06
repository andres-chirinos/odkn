"""Black-box backward-compatibility contract tests for root `odkn` and all 15 flat legacy shims."""

from __future__ import annotations

import warnings

import odkn
import odkn.attestation
import odkn.cli
import odkn.client
import odkn.contracts
import odkn.crosswalk
import odkn.mcp_server
import odkn.models
import odkn.okf
import odkn.packager
import odkn.profiler
import odkn.providers
import odkn.schemas
import odkn.tlp
import odkn.validator
import odkn.verifier

SHIM_MODULES_AND_SYMBOLS: dict[object, tuple[str, ...]] = {
    odkn.attestation: (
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
    odkn.cli: (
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
    odkn.client: ("ODKNClient",),
    odkn.contracts: (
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
    odkn.crosswalk: (
        "REQUIRED_CROSSWALK_COLUMNS",
        "VALID_CARDINALITIES",
        "WEIGHT_TOLERANCE",
        "DEFAULT_CROSSWALK_MAX_ROWS",
        "DEFAULT_CROSSWALK_MAX_BYTES",
        "iter_local_csv_distributions",
        "validate_crosswalk_csv",
        "validate_crosswalks_and_variables",
    ),
    odkn.mcp_server: (
        "UNIFORM_MCP_ERROR_MESSAGE",
        "MCP_CONCEPT_PROFILES_MAX_BYTES",
        "MCP_SCHEMA_MARKDOWN_MAX_BYTES",
        "MCP_SCHEMA_MARKDOWN_MAX_FIELDS",
        "MCPServer",
    ),
    odkn.models: (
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
    odkn.okf: (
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
    odkn.packager: (
        "DEFAULT_MAX_TOTAL_BYTES",
        "DEFAULT_MAX_FILES",
        "open_bundle",
        "pack_bundle_tar_gz",
    ),
    odkn.profiler: (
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
    odkn.providers: (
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
    odkn.schemas: (
        "SCHEMA_NAMES",
        "default_schema_dir",
        "load_schema_doc",
        "load_validator",
        "load_default_validator",
        "load_def_validator",
    ),
    odkn.tlp: (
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
    odkn.validator: (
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
    odkn.verifier: (
        "DRIFT_MAX_BYTES",
        "DRIFT_PROFILE_MAX_BYTES",
        "DRIFT_HEARTBEAT_MAX_BYTES",
        "DRIFT_SUMMARY_MAX_CHARS",
        "passes_min_trust",
        "passes_descriptor_min_trust",
        "BundleVerifier",
    ),
}


def test_all_fifteen_legacy_shims_preserve_164_symbols_with_zero_warnings_and_is_identity() -> None:
    assert len(odkn.__all__) == 88
    assert len(SHIM_MODULES_AND_SYMBOLS) == 15
    assert sum(len(v) for v in SHIM_MODULES_AND_SYMBOLS.values()) == 164

    root_all = set(odkn.__all__)
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        for shim_mod, symbols in SHIM_MODULES_AND_SYMBOLS.items():
            assert set(getattr(shim_mod, "__all__", ())) == set(symbols)
            for sym in symbols:
                val = getattr(shim_mod, sym)
                if sym in root_all:
                    assert val is getattr(odkn, sym)
