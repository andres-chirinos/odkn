"""Outbound (driven) infrastructure adapters implementing odkn.domain.ports."""

from __future__ import annotations

from .contract_adapters import (
    FrictionlessContractAdapter,
    ODCSContractAdapter,
    OpenAPIContractAdapter,
    default_contract_registry,
)
from .crypto_ed25519 import (
    LocalPubKeyProvider,
    ed25519_key_id,
    ed25519_public_pem_to_kid,
    load_ed25519_private_key_pem,
    make_ed25519_signer,
)
from .csv_profiler import CSVDistributionProfiler, default_profiler_registry
from .fs_bundle import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_TOTAL_BYTES,
    AtomicFileSystemWriter,
    BundleFS,
    open_bundle,
    pack_archive_tar_gz,
    write_host_file_atomic,
)
from .git_probe import GitSubprocessRevisionProbe, compute_bundle_tree_hash, resolve_git_main_sha
from .jsonschema_validator import (
    SCHEMA_NAMES,
    default_schema_dir,
    load_def_validator,
    load_default_validator,
    load_schema_doc,
    load_validator,
    make_schema_validator_fn,
)
from .provider_registry import ProviderRegistry
from .snapshot_state import FileLockSnapshotStateStore
from .yaml_parser import (
    dump_trust_config_yaml,
    load_trust_config_yaml,
    parse_contract_bytes,
    parse_document,
)

__all__ = [
    "AtomicFileSystemWriter",
    "BundleFS",
    "CSVDistributionProfiler",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "FileLockSnapshotStateStore",
    "FrictionlessContractAdapter",
    "GitSubprocessRevisionProbe",
    "LocalPubKeyProvider",
    "ODCSContractAdapter",
    "OpenAPIContractAdapter",
    "ProviderRegistry",
    "SCHEMA_NAMES",
    "compute_bundle_tree_hash",
    "default_contract_registry",
    "default_profiler_registry",
    "default_schema_dir",
    "dump_trust_config_yaml",
    "ed25519_key_id",
    "ed25519_public_pem_to_kid",
    "load_def_validator",
    "load_default_validator",
    "load_ed25519_private_key_pem",
    "load_schema_doc",
    "load_trust_config_yaml",
    "load_validator",
    "make_ed25519_signer",
    "make_schema_validator_fn",
    "open_bundle",
    "pack_archive_tar_gz",
    "parse_contract_bytes",
    "parse_document",
    "resolve_git_main_sha",
    "write_host_file_atomic",
]
