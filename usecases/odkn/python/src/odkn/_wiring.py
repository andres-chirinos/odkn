"""Acyclic downward Composition Root wiring default adapters into pure application workflows."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .adapters.contract_adapters import default_contract_registry
from .adapters.crypto_ed25519 import (
    ed25519_key_id,
    ed25519_public_pem_to_kid,
    load_ed25519_private_key_pem,
    make_ed25519_signer,
)
from .adapters.csv_profiler import default_profiler_registry
from .adapters.fs_bundle import (
    AtomicFileSystemWriter,
    BundleFS,
    open_bundle,
    pack_archive_tar_gz,
    stage_and_replace_export_dir,
    write_host_file_atomic,
)
from .adapters.git_probe import GitSubprocessRevisionProbe
from .adapters.jsonschema_validator import (
    load_def_validator,
    load_default_validator,
    make_schema_validator_fn,
)
from .adapters.provider_registry import ProviderRegistry
from .adapters.snapshot_state import FileLockSnapshotStateStore
from .adapters.yaml_parser import (
    dump_trust_config_yaml,
    load_trust_config_yaml,
    parse_contract_bytes,
    parse_document,
)
from .application.bundle_verifier import BundleVerifierCore
from .application.catalog_export import export_catalog_workflow
from .application.crosswalk_service import (
    iter_local_csv_distributions_workflow,
    validate_crosswalk_csv_workflow,
    validate_crosswalks_workflow,
)
from .application.manifest_service import generate_manifest_workflow
from .application.profile_bundle import profile_bundle_workflow
from .application.schema_index_service import (
    extract_concept_contract_fields_workflow,
    resolve_variable_binding_workflow,
    sync_schema_indexes_workflow,
    synthesize_concept_schema_markdown_workflow,
)
from .application.sign_bundle import (
    sign_artifact_workflow,
    sign_bundle_layers_workflow,
    sign_concept_workflow,
    sign_index_workflow,
    sign_snapshot_workflow,
)
from .application.validate_bundle import (
    validate_and_verify_bundle_workflow,
    validate_bundle_workflow,
    walk_concepts_workflow,
    walk_navigation_files_workflow,
)
from .application.verify_bundle import (
    harvest_bundle_trust_keys_workflow,
    verify_bundle_workflow,
)
from .domain.crosswalk_rules import DEFAULT_CROSSWALK_MAX_BYTES, DEFAULT_CROSSWALK_MAX_ROWS
from .domain.drift_rules import DEFAULT_PROFILE_MAX_BYTES, DEFAULT_PROFILE_MAX_ROWS
from .domain.models import (
    ATTESTATION_ROLE_CURATOR,
    ATTESTATION_ROLE_CUSTODIAN,
    BundleVerifyResult,
    CatalogExportOptions,
    CatalogExportReport,
    ConceptEntry,
    ContractField,
    Finding,
    NodeTrustConfig,
    ValidationOptions,
    VerifiedConceptView,
)
from .domain.okf_rules import LOCALPUBKEY_PROVIDER_ID
from .domain.ports import (
    ContractAdapterRegistry,
    ContractSchemaAdapter,
    Ed25519SignFn,
    ProfilerRegistry,
    ProviderLookupPort,
    ReadableBundlePort,
    SnapshotStateStorePort,
    VerificationProvider,
    VerifyOptions,
)
from .domain.value_objects import SecurityClassification, Timestamp

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _ensure_provider_lookup(
    providers: ProviderLookupPort | Mapping[str, VerificationProvider] | None,
) -> ProviderLookupPort:
    if isinstance(providers, ProviderLookupPort):
        return providers
    return ProviderRegistry(providers=providers)


def _ensure_state_store(state_dir: str | Path | None) -> SnapshotStateStorePort:
    return FileLockSnapshotStateStore(state_dir=state_dir)


def walk_concepts(bundle: ReadableBundlePort, *, allow_typed_subdir_index: bool = False) -> list[ConceptEntry]:
    """Discover OKF concept .md files, excluding reserved navigation files and dot-prefixed paths."""
    return walk_concepts_workflow(
        bundle,
        parse_document_fn=parse_document,
        allow_typed_subdir_index=allow_typed_subdir_index,
    )


def walk_navigation_files(bundle: ReadableBundlePort) -> list[str]:
    """Return sorted bundle-relative paths of all **/index.md and **/log.md files excluding dotdirs."""
    return walk_navigation_files_workflow(bundle)


def _validation_schemas(opts: ValidationOptions):
    fm_schema = make_schema_validator_fn(load_default_validator("odkn-frontmatter", opts.schema_path))
    access_schema = make_schema_validator_fn(load_default_validator("odkn-access-descriptor", opts.access_schema_path))
    policy_schema = make_schema_validator_fn(load_default_validator("odkn-governance-hint", opts.policy_schema_path))
    manifest_schema = make_schema_validator_fn(load_default_validator("odkn-manifest", opts.manifest_schema_path))
    return fm_schema, access_schema, policy_schema, manifest_schema


def validate_bundle_fs(bundle: ReadableBundlePort, opts: ValidationOptions | None = None) -> list[Finding]:
    """Validate an in-memory or filesystem bundle structurally."""
    v_opts = opts or ValidationOptions()
    fm_s, acc_s, pol_s, man_s = _validation_schemas(v_opts)
    return validate_bundle_workflow(
        bundle,
        v_opts,
        parse_document_fn=parse_document,
        fm_schema=fm_s,
        access_schema=acc_s,
        policy_schema=pol_s,
        manifest_schema=man_s,
        contract_registry=default_contract_registry() if v_opts.check_crosswalk else None,
        parse_contract_fn=parse_contract_bytes if v_opts.check_crosswalk else None,
    )


def validate_bundle_dir(bundle_dir: str | Path, opts: ValidationOptions | None = None) -> list[Finding]:
    """Validate a bundle directory structurally."""
    return validate_bundle_fs(BundleFS(root_dir=Path(bundle_dir)), opts)


def validate_and_verify_bundle(
    bundle_path: str | Path | ReadableBundlePort,
    val_opts: ValidationOptions | None = None,
    *,
    verify: bool = False,
    verify_opts: VerifyOptions | None = None,
) -> list[Finding]:
    """Validate and optionally verify a bundle in a single verified control-plane pass."""
    bfs = bundle_path if isinstance(bundle_path, ReadableBundlePort) else open_bundle(bundle_path)
    v_opts = val_opts or ValidationOptions()
    fm_s, acc_s, pol_s, man_s = _validation_schemas(v_opts)
    return validate_and_verify_bundle_workflow(
        bfs,
        v_opts,
        verify=verify,
        verify_opts=verify_opts,
        parse_document_fn=parse_document,
        fm_schema=fm_s,
        access_schema=acc_s,
        policy_schema=pol_s,
        manifest_schema=man_s,
        provider_lookup_factory=lambda vo: _ensure_provider_lookup(vo.providers),
        state_store_factory=lambda vo: _ensure_state_store(vo.state_dir),
        contract_registry=default_contract_registry() if v_opts.check_crosswalk else None,
        parse_contract_fn=parse_contract_bytes if v_opts.check_crosswalk else None,
    )


def verify_bundle_fs(bundle: ReadableBundlePort, opts: VerifyOptions | None = None) -> BundleVerifyResult:
    """Verify all concept, index, snapshot, access, and policy attestations offline in one pass."""
    v_opts = opts or VerifyOptions()
    return verify_bundle_workflow(
        bundle,
        v_opts,
        parse_document_fn=parse_document,
        provider_lookup=_ensure_provider_lookup(v_opts.providers),
        state_store=_ensure_state_store(v_opts.state_dir),
    )


def load_node_trust_config(
    config_path: str | Path = "",
    *,
    allow_default_paths: bool = True,
) -> NodeTrustConfig:
    """Load and schema-validate NodeTrustConfig YAML under strict YAML 1.2 Core Schema."""
    path_str = str(config_path) if config_path else ""
    if not path_str:
        if not allow_default_paths:
            return NodeTrustConfig()
        default_path = Path.home() / ".config" / "odkn" / "trust_providers.yaml"
        if not default_path.is_file():
            return NodeTrustConfig()
        path_str = str(default_path)

    raw = Path(path_str).read_text(encoding="utf-8")
    parsed = load_trust_config_yaml(raw, source_label=path_str)
    if not parsed:
        return NodeTrustConfig()

    validator = load_def_validator("odkn-provider-cid", "nodeTrustConfig")
    errors = sorted(validator.iter_errors(parsed), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        loc = ".".join(str(p) for p in first.path) or "<root>"
        raise ValueError(f"invalid node trust config at {loc}: {first.message}")

    return NodeTrustConfig.from_dict(parsed)


def sign_concept_ed25519(
    bundle_root: str | Path,
    concept_rel_path: str,
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    *,
    attestation_role: str = "",
    expires_at: datetime | None = None,
    generation: int = 1,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    writer = AtomicFileSystemWriter(root)
    sig_rel = sign_concept_workflow(
        bfs,
        writer,
        concept_rel_path,
        make_ed25519_signer(private_key, key_id),
        parse_document_fn=parse_document,
        provider_id=provider_id,
        now=now,
        attestation_role=attestation_role,
        expires_at=expires_at,
        generation=generation,
    )
    return root / sig_rel


def sign_artifact_ed25519(
    bundle_root: str | Path,
    concept_id: str,
    layer: str,
    private_key: Ed25519PrivateKey,
    key_id: str,
    attestation_role: str = str(ATTESTATION_ROLE_CURATOR),
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    *,
    expires_at: datetime | None = None,
    generation: int = 1,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    writer = AtomicFileSystemWriter(root)
    sig_rel = sign_artifact_workflow(
        bfs,
        writer,
        concept_id,
        layer,
        make_ed25519_signer(private_key, key_id),
        attestation_role=attestation_role,
        provider_id=provider_id,
        now=now,
        expires_at=expires_at,
        generation=generation,
    )
    return root / sig_rel


def sign_index_ed25519(
    bundle_root: str | Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
    *,
    expires_at: datetime | None = None,
    generation: int = 1,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    writer = AtomicFileSystemWriter(root)
    sig_rel = sign_index_workflow(
        bfs,
        writer,
        make_ed25519_signer(private_key, key_id),
        provider_id=provider_id,
        now=now,
        expires_at=expires_at,
        generation=generation,
    )
    return root / sig_rel


def sign_snapshot_ed25519(
    bundle_root: str | Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
    *,
    expires_at: datetime | None = None,
    generation: int = 1,
    provider_id: str = LOCALPUBKEY_PROVIDER_ID,
    now: datetime | None = None,
) -> Path:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    writer = AtomicFileSystemWriter(root)
    sig_rel = sign_snapshot_workflow(
        bfs,
        writer,
        make_ed25519_signer(private_key, key_id),
        parse_document_fn=parse_document,
        expires_at=expires_at,
        generation=generation,
        provider_id=provider_id,
        now=now,
    )
    return root / sig_rel


def sign_bundle_layers(
    bundle_root: str | Path,
    keys: Ed25519PrivateKey | Mapping[str, tuple[Ed25519PrivateKey, str]],
    *,
    key_id: str | None = None,
    generation: int = 1,
    expires_at: datetime | None = None,
    now: datetime | None = None,
    attestation_role: str = str(ATTESTATION_ROLE_CUSTODIAN),
) -> dict[str, Path]:
    root = Path(bundle_root).resolve()
    bfs = BundleFS(root_dir=root)
    writer = AtomicFileSystemWriter(root)

    def _resolve_signer(role: str) -> Ed25519SignFn:
        if isinstance(keys, Mapping):
            if role not in keys:
                raise ValueError(f"missing signing key for required role {role!r}")
            k_obj, k_id = keys[role]
            return make_ed25519_signer(k_obj, k_id)
        return make_ed25519_signer(keys, key_id or ed25519_key_id(keys))

    written_rels = sign_bundle_layers_workflow(
        bfs,
        writer,
        _resolve_signer,
        parse_document_fn=parse_document,
        generation=generation,
        expires_at=expires_at,
        now=now,
        attestation_role=attestation_role,
    )
    return {k: root / rel for k, rel in written_rels.items()}


def generate_manifest(bundle: ReadableBundlePort, now: datetime | None = None) -> bytes:
    """Generate .odkn/manifest.json conforming strictly to odkn-manifest.schema.json."""
    return generate_manifest_workflow(bundle, parse_document_fn=parse_document, now=now)


def pack_bundle_tar_gz(bundle_dir: str | Path, out_path: str | Path, manifest_bytes: bytes | None = None) -> Path:
    """Package a bundle directory into a portable .tar.gz preserving .odkn/ and excluding .git/."""
    return pack_archive_tar_gz(
        bundle_dir,
        out_path,
        manifest_bytes=manifest_bytes,
        manifest_builder=generate_manifest,
    )


def iter_local_csv_distributions(concept: ConceptEntry) -> list[str]:
    return iter_local_csv_distributions_workflow(concept)


def validate_crosswalk_csv(
    bundle: ReadableBundlePort,
    concept: ConceptEntry,
    csv_rel: str,
    *,
    max_rows: int = DEFAULT_CROSSWALK_MAX_ROWS,
    max_bytes: int = DEFAULT_CROSSWALK_MAX_BYTES,
) -> list[Finding]:
    return validate_crosswalk_csv_workflow(
        bundle,
        concept,
        csv_rel,
        max_rows=max_rows,
        max_bytes=max_bytes,
    )


def validate_crosswalks_and_variables(
    bundle: ReadableBundlePort,
    *,
    registry: ContractAdapterRegistry | None = None,
    max_rows: int = DEFAULT_CROSSWALK_MAX_ROWS,
    max_bytes: int = DEFAULT_CROSSWALK_MAX_BYTES,
) -> list[Finding]:
    return validate_crosswalks_workflow(
        bundle,
        parse_document_fn=parse_document,
        parse_contract_fn=parse_contract_bytes,
        registry=registry or default_contract_registry(),
        max_rows=max_rows,
        max_bytes=max_bytes,
    )


def extract_concept_contract_fields(
    bundle: ReadableBundlePort,
    concept: ConceptEntry,
    registry: ContractAdapterRegistry | None = None,
    *,
    asset_reader: Callable[[str], bytes] | None = None,
) -> tuple[list[ContractField], list[Finding]]:
    return extract_concept_contract_fields_workflow(
        bundle,
        concept,
        registry or default_contract_registry(),
        parse_contract_fn=parse_contract_bytes,
        asset_reader=asset_reader,
    )


def resolve_variable_binding_for_contract(
    bundle: ReadableBundlePort,
    var_concept: ConceptEntry,
    registry: ContractAdapterRegistry,
    *,
    contract_cache: MutableMapping[str, tuple[ContractSchemaAdapter | None, list[ContractField]]] | None = None,
    asset_reader: Callable[[str], bytes] | None = None,
) -> tuple[str, ContractField | None]:
    return resolve_variable_binding_workflow(
        bundle,
        var_concept,
        registry,
        parse_contract_fn=parse_contract_bytes,
        contract_cache=contract_cache,
        asset_reader=asset_reader,
    )


def synthesize_concept_schema_markdown(
    bundle: ReadableBundlePort,
    item: VerifiedConceptView,
    servable_entries: Sequence[VerifiedConceptView],
    registry: ContractAdapterRegistry | None = None,
    *,
    asset_reader: Callable[[str], bytes] | None = None,
    field_cache: MutableMapping[tuple[str, str], tuple[str, list[ContractField]]] | None = None,
    require_verified: bool = False,
    max_fields: int = 500,
) -> tuple[str, bool, SecurityClassification]:
    return synthesize_concept_schema_markdown_workflow(
        bundle,
        item,
        servable_entries,
        registry or default_contract_registry(),
        parse_contract_fn=parse_contract_bytes,
        asset_reader=asset_reader,
        field_cache=field_cache,
        require_verified=require_verified,
        max_fields=max_fields,
    )


def sync_schema_indexes(
    bundle_root: str | Path,
    *,
    check: bool = False,
    stdout_only: bool = False,
    registry: ContractAdapterRegistry | None = None,
) -> dict[str, Any]:
    root = Path(bundle_root)
    if not root.is_dir():
        raise ValueError("schema-index requires a mutable bundle directory (archives are immutable)")
    bfs = BundleFS(root_dir=root)
    writer = None if (check or stdout_only) else AtomicFileSystemWriter(root)
    return sync_schema_indexes_workflow(
        bfs,
        writer,
        parse_document_fn=parse_document,
        parse_contract_fn=parse_contract_bytes,
        registry=registry or default_contract_registry(),
        check=check,
        stdout_only=stdout_only,
    )


def profile_bundle_dir(
    bundle_root: str | Path,
    *,
    concept_id: str | None = None,
    now: datetime | None = None,
    max_rows: int = DEFAULT_PROFILE_MAX_ROWS,
    max_bytes: int = DEFAULT_PROFILE_MAX_BYTES,
    strict: bool = False,
    registry: ProfilerRegistry | None = None,
    contract_registry: ContractAdapterRegistry | None = None,
) -> dict[str, Any]:
    root = Path(bundle_root)
    if not root.is_dir():
        raise ValueError("profile requires a mutable bundle directory (archives are immutable)")
    bfs = BundleFS(root_dir=root)
    writer = AtomicFileSystemWriter(root)
    git_probe = GitSubprocessRevisionProbe(root)
    return profile_bundle_workflow(
        bfs,
        writer,
        git_probe,
        parse_document_fn=parse_document,
        parse_contract_fn=parse_contract_bytes,
        concept_drift_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "conceptDrift")),
        heartbeat_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "runHeartbeat")),
        observed_profile_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "observedProfile")),
        profiler_registry=registry or default_profiler_registry(),
        contract_registry=contract_registry or default_contract_registry(),
        concept_id=concept_id,
        now=now,
        max_rows=max_rows,
        max_bytes=max_bytes,
        strict=strict,
    )


def harvest_bundle_trust_keys(bundle_path: str | Path) -> tuple[list[str], set[str]]:
    bfs = open_bundle(bundle_path)
    return harvest_bundle_trust_keys_workflow(bfs)


def resolve_export_clock(
    now_arg: str | datetime | None = None,
    env: Mapping[str, str] | None = None,
) -> datetime:
    """Resolve deterministic export clock: explicit now/--now -> $SOURCE_DATE_EPOCH -> UTC."""
    if isinstance(now_arg, datetime):
        if now_arg.tzinfo is None:
            raise ValueError("now datetime must be timezone-aware (UTC)")
        return now_arg.astimezone(UTC)
    if isinstance(now_arg, str) and now_arg.strip():
        return Timestamp.parse(now_arg.strip(), allow_naive_utc=False).dt
    source_env = env if env is not None else os.environ
    raw_epoch = source_env.get("SOURCE_DATE_EPOCH")
    if raw_epoch is not None and raw_epoch != "":
        s_epoch = raw_epoch.strip()
        if not s_epoch.lstrip("-").isdigit():
            raise ValueError(f"invalid SOURCE_DATE_EPOCH {raw_epoch!r}; expected integer epoch seconds")
        return datetime.fromtimestamp(int(s_epoch), tz=UTC)
    return datetime.now(UTC)


def export_catalog_dirs(
    bundles: str | Path | ReadableBundlePort | Sequence[str | Path | ReadableBundlePort],
    output_dir: str | Path,
    *,
    bundle_slugs: Sequence[str] | None = None,
    min_trust: str = "discovery",
    max_tlp: str = "TLP:CLEAR",
    acknowledge_static_exposure: bool = False,
    max_preview_rows: int = 50,
    emit_csv: bool = False,
    allow_empty: bool = False,
    node_config: NodeTrustConfig | None = None,
    providers: ProviderLookupPort | Mapping[str, VerificationProvider] | None = None,
    state_dir: str | Path | None = None,
    allow_default_paths: bool = True,
    audit_report_path: str | Path | None = None,
    now: str | datetime | None = None,
) -> CatalogExportReport:
    """Wire default adapters and compile 1..N ODKN bundles into a staged static catalog directory."""
    if isinstance(bundles, (str, Path)) or isinstance(bundles, ReadableBundlePort):
        raw_list: list[str | Path | ReadableBundlePort] = [bundles]
    else:
        raw_list = list(bundles)

    out_path = Path(output_dir)
    if out_path.is_symlink():
        raise ValueError(f"output_dir must not be a symlink: {output_dir!r}")
    resolved_out = out_path.resolve()

    if audit_report_path is not None:
        audit_p = Path(audit_report_path)
        if audit_p.is_symlink():
            raise ValueError(f"audit_report_path must not be a symlink: {audit_report_path!r}")
        resolved_audit = audit_p.resolve()
        if resolved_audit == resolved_out or resolved_out in resolved_audit.parents:
            raise ValueError(f"audit_report_path {resolved_audit} must reside outside output_dir {resolved_out}")

    resolved_now = resolve_export_clock(now)
    cfg = (
        node_config
        if node_config is not None
        else load_node_trust_config("", allow_default_paths=allow_default_paths)
    )
    provider_lookup = _ensure_provider_lookup(providers)
    state_store = _ensure_state_store(state_dir)

    opened_bundles: list[tuple[str, ReadableBundlePort]] = []
    forbidden_roots: list[Path] = []
    for item in raw_list:
        if isinstance(item, ReadableBundlePort):
            opened_bundles.append(("", item))
        else:
            p = Path(item)
            forbidden_roots.append(p.resolve())
            opened_bundles.append((str(p), open_bundle(p)))

    opts = CatalogExportOptions(
        min_trust=min_trust,
        max_tlp=max_tlp,
        acknowledge_static_exposure=acknowledge_static_exposure,
        max_preview_rows=max_preview_rows,
        emit_csv=emit_csv,
        allow_empty=allow_empty,
        bundle_slugs=tuple(bundle_slugs) if bundle_slugs else (),
        now=resolved_now,
    )

    with stage_and_replace_export_dir(out_path, forbidden_roots) as writer:
        report = export_catalog_workflow(
            opened_bundles,
            writer,
            opts,
            output_dir_label=str(resolved_out),
            node_config=cfg,
            parse_document_fn=parse_document,
            parse_contract_fn=parse_contract_bytes,
            fm_schema=make_schema_validator_fn(load_default_validator("odkn-frontmatter")),
            access_schema=make_schema_validator_fn(load_default_validator("odkn-access-descriptor")),
            policy_schema=make_schema_validator_fn(load_default_validator("odkn-governance-hint")),
            manifest_schema=make_schema_validator_fn(load_default_validator("odkn-manifest")),
            concept_drift_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "conceptDrift")),
            heartbeat_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "runHeartbeat")),
            observed_profile_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "observedProfile")),
            catalog_export_schema=make_schema_validator_fn(load_default_validator("odkn-catalog-export")),
            contract_registry=default_contract_registry(),
            provider_lookup=provider_lookup,
            state_store=state_store,
        )

    if audit_report_path is not None:
        audit_text = json.dumps(report.to_dict(), sort_keys=True, ensure_ascii=False, indent=2) + "\n"
        write_host_file_atomic(audit_report_path, audit_text, mode=0o644)

    return report


def write_trust_config_file(
    target_path: str | Path,
    doc: dict[str, Any],
    *,
    mode: int = 0o600,
) -> None:
    write_host_file_atomic(target_path, dump_trust_config_yaml(doc), mode=mode)


class BundleVerifier(BundleVerifierCore):
    """Default-wired offline fail-closed BundleVerifier accepting paths, archives, or ReadableBundlePort."""

    def __init__(
        self,
        bundle_path: str | Path | ReadableBundlePort,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        now: datetime | None = None,
        *,
        providers: ProviderLookupPort | Mapping[str, VerificationProvider] | None = None,
        state_dir: str | Path | None = None,
        allow_default_paths: bool = True,
    ) -> None:
        self._source = bundle_path
        self.allow_default_paths = allow_default_paths
        resolved_cfg = (
            node_config
            if node_config is not None
            else load_node_trust_config("", allow_default_paths=allow_default_paths)
        )
        initial_bundle: ReadableBundlePort = (
            bundle_path if isinstance(bundle_path, ReadableBundlePort) else open_bundle(bundle_path)
        )
        reopen_fn: Callable[[], ReadableBundlePort] | None = (
            None
            if isinstance(bundle_path, ReadableBundlePort)
            else (lambda: open_bundle(bundle_path))  # type: ignore[arg-type]
        )
        super().__init__(
            initial_bundle,
            min_trust=min_trust,
            node_config=resolved_cfg,
            now=now,
            provider_lookup=_ensure_provider_lookup(providers),
            state_store=_ensure_state_store(state_dir),
            parse_document_fn=parse_document,
            concept_drift_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "conceptDrift")),
            heartbeat_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "runHeartbeat")),
            observed_profile_schema=make_schema_validator_fn(load_def_validator("odkn-drift", "observedProfile")),
            reopen_bundle_fn=reopen_fn,
        )


__all__ = [
    "BundleVerifier",
    "default_contract_registry",
    "ed25519_key_id",
    "ed25519_public_pem_to_kid",
    "export_catalog_dirs",
    "extract_concept_contract_fields",
    "generate_manifest",
    "harvest_bundle_trust_keys",
    "iter_local_csv_distributions",
    "load_ed25519_private_key_pem",
    "load_node_trust_config",
    "open_bundle",
    "pack_bundle_tar_gz",
    "profile_bundle_dir",
    "resolve_export_clock",
    "resolve_variable_binding_for_contract",
    "sign_artifact_ed25519",
    "sign_bundle_layers",
    "sign_concept_ed25519",
    "sign_index_ed25519",
    "sign_snapshot_ed25519",
    "sync_schema_indexes",
    "synthesize_concept_schema_markdown",
    "validate_and_verify_bundle",
    "validate_bundle_dir",
    "validate_bundle_fs",
    "validate_crosswalk_csv",
    "validate_crosswalks_and_variables",
    "verify_bundle_fs",
    "walk_concepts",
    "walk_navigation_files",
    "write_trust_config_file",
]
