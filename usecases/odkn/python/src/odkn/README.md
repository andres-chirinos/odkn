# odkn

## Overview

Native Python 3.11+ SDK, Draft 2020-12 JSON Schema validator, offline Ed25519 DSSE v1.0 signer/verifier, fail-closed `BundleVerifier`, `.tar.gz` packager, offline JSON-RPC 2.0 MCP stdio server, and Click CLI (`odkn`) implementing the Open Data Knowledge Network (ODKN v0.3) profile over Open Knowledge Format (OKF v0.3).

## Interface

- Public package exports (`__init__.py:__all__`): `ODKN_VERSION`, `SCHEMA_VERSION`, `TLP_*`, `UNIFORM_MCP_ERROR_MESSAGE`, `BundleFS`, `BundleVerifier`, `ConceptEntry`, `Finding`, `MCPServer`, `NodeProviderOverride`, `NodeTrustConfig`, `OKFDocument`, `ValidationOptions`, `VerificationReport`, `VerifyConceptResult`, `VerifyOptions`, `extract_bundle_tlp_ceiling`, `extract_tlp_tags`, `generate_manifest`, `is_restricted_tlp`, `load_node_trust_config`, `open_bundle`, `pack_bundle_tar_gz`, `parse_document`, `parse_tlp`, `resolve_bundle_path`, `sign_artifact_ed25519`, `sign_concept_ed25519`, `sign_index_ed25519`, `sort_findings`, `tlp_rank`, `validate_bundle_dir`, `validate_bundle_fs`, `verify_bundle_fs`, `walk_concepts`.
- Models & diagnostics (`models.py`): `Finding`, `AttributionResult`, `VerificationReport`, `VerifyConceptResult`, `NodeProviderOverride`, `NodeTrustConfig`, `sort_findings`, and severity/role/provenance constants.
- OKF parsing & root-confined FS (`okf.py`): `OKFDocument`, `ConceptEntry`, `BundleFS`, `parse_document`, `validate_concept_id`, `resolve_bundle_path`, `parse_timestamp`, `walk_concepts`.
- FIRST TLP 2.0 lattice (`tlp.py`): `parse_tlp`, `tlp_rank`, `is_restricted_tlp`, `is_tlp_prefixed`, `extract_tlp_tags`, `extract_bundle_tlp_ceiling`.
- JSON Schema loader (`schemas.py`): `SCHEMA_NAMES`, `default_schema_dir`, `load_validator`, `load_default_validator`.
- Bundle opener & packager (`packager.py`): `open_bundle`, `pack_bundle_tar_gz`.
- Offline DSSE Ed25519 attestation (`attestation.py`): `VerifyOptions`, `BundleVerifyResult`, `dsse_pae`, `sha256_hex`, `load_node_trust_config`, `sign_concept_ed25519`, `sign_artifact_ed25519`, `sign_index_ed25519`, `generate_manifest`, `verify_bundle_fs`.
- Offline Layer 1/2/3 validator (`validator.py`): `ValidationOptions`, `validate_bundle_dir`, `validate_bundle_fs`, `scan_ipi`, `scan_pii`.
- Fail-closed verifier & cache (`verifier.py`): `BundleVerifier` (`reload`, `can_serve_concept`, `list_concepts`, `get_concept_body`, `verify_concept`, `verify_all`), `passes_min_trust`, `passes_descriptor_min_trust`.
- Offline MCP stdio server (`mcp_server.py`): `MCPServer` (`handle_request`, `serve_stdio`), `UNIFORM_MCP_ERROR_MESSAGE`; exposes tools `list_concepts`, `get_concept`, `get_trust_report`, `get_access_descriptor`, `get_governance_hint`.
- Click CLI (`cli.py`): `main`, `validate_cmd`, `verify_cmd`, `pack_cmd`, `mcp_group`, `mcp_serve_cmd` (`odkn validate`, `odkn verify --concept|--all|--stdin`, `odkn pack`, `odkn mcp serve`).

## Invariants

- All bundle reads and path resolutions stay strictly confined to bundle root; `..`, whitespace/backslashes, and escaping symlinks are rejected (`okf.py:BundleFS._safe_path`, `okf.py:resolve_bundle_path`).
- Frontmatter parsing rejects duplicate YAML keys, preserves timestamps as strings, requires a top-level mapping, and flags YAML 1.1 ambiguous scalar keys with `ODKN-W007` (`okf.py:_StrictYAML12Loader`, `okf.py:parse_document`).
- `walk_concepts` excludes dotfiles/dotdirs and root `index.md`, `log.md`, `README.md`, returning concepts sorted by `concept_id` (`okf.py:walk_concepts`).
- Diagnostics sort deterministically by `(path, code, subcode, severity, message)` (`models.py:sort_findings`).
- Enforces uppercase FIRST TLP 2.0 lattice; forbids `TLP:RED` in Git (`ODKN-E011`/`TLP_RED_IN_GIT`), multiple TLP tags per concept (`TLP_MULTIPLE_TAGS`), exceeding `x-odkn.tlp_ceiling` (`TLP_CEILING_EXCEEDED`), and upward local TLP references (`TLP_UPWARD_REFERENCE`) (`tlp.py:parse_tlp`, `validator.py:_validate_tlp_and_visibility`).
- Governance hints must set `authoritative: false` (`ODKN-E009`), confine `odrl_policy_ref.path` under `.odkn/policy/` with valid SHA-256 (`ODKN-E003`/`ODKN-E005`), and set `allow_external_llm_context: false` for `L2`/`L3` or TLP >= `TLP:GREEN` (`ODKN-E012`) (`validator.py:_validate_concept_policy`).
- `cli-sandbox` prohibits `env_allowlist`, `secret_ref`, `env`, `binary_sha256`, and shell binaries; requires `--` before placeholder dicts in `argv_template` and `sha256:` `container_image_digest` for `oci-ro` (`ODKN-E010`) (`validator.py:_validate_concept_access`, `validator.py:_validate_cli_sandbox`).
- Deprecated local distributions require a redistributable SPDX license, size <= 10 MiB, and zero IPI/PII (`ODKN-E006`) (`validator.py:_validate_deprecated_raw`).
- Offline DSSE verification enforces role-scoped Ed25519 signers (`concept_signer`, `ops_signer`, `cli_executor_signer`, `governance_signer`), SHA-256 coverage of concept Markdown and local assets, and key revocation checks (`SIG_REVOKED_OR_SUSPENDED`) (`attestation.py:verify_bundle_fs`).
- `BundleVerifier` fails closed on `INDEX_SIG_INVALID` or degraded/corrupted policy layer when `min_trust != "discovery"` or restricted, enforcing `discovery`/`production`/`regulated` profiles (`verifier.py:BundleVerifier.can_serve_concept`, `verifier.py:BundleVerifier.verify_concept`).
- `MCPServer` rejects `INDEX_SIG_INVALID` bundles at init and collapses per-concept errors to uniform JSON-RPC `-32000` `UNIFORM_MCP_ERROR_MESSAGE` in non-`discovery` or restricted-TLP mode (`mcp_server.py:MCPServer.__init__`, `mcp_server.py:_format_error`).
- `odkn verify` requires exactly one of `--concept`, `--all`, or `--stdin`, exiting with code 2 otherwise (`cli.py:verify_cmd`).

## Side Effects

- `sign_concept_ed25519`, `sign_artifact_ed25519`, and `sign_index_ed25519` create directories and write `.sig.json` DSSE files under `<bundle_root>/.odkn/attestations/` (`attestation.py`).
- `pack_bundle_tar_gz` creates parent directories and writes a `.tar.gz` archive containing bundle files (excluding `.git/`) and `.odkn/manifest.json` (`packager.py:pack_bundle_tar_gz`).
- `load_node_trust_config` reads YAML trust config from an explicit path or `~/.config/odkn/trust_providers.yaml` (`attestation.py:load_node_trust_config`).
- `load_validator` and `load_default_validator` read Draft 2020-12 schema files from `usecases/odkn/schema/` (or override path) and cache validators via `lru_cache(maxsize=16)` (`schemas.py`).
- `open_bundle` and `BundleFS` read local directories or `.tar.gz`/`.tgz`/`.zip` archives into memory; strictly offline with no network I/O (`packager.py:open_bundle`, `okf.py:BundleFS`).
- `MCPServer.serve_stdio` and `_format_error` perform JSON-RPC stdin/stdout I/O and write error diagnostics to `err_writer` (`stderr`) (`mcp_server.py`).
- CLI commands write output/NDJSON to `stdout`/`stderr` and exit via `sys.exit(0|1|2)` (`cli.py`).

## Verification

- Run (from `usecases/odkn/python`): `pytest`
