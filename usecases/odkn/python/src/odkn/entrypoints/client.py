"""Composable ODKNClient session factory driving entrypoint for downstream Python SDKs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from .._wiring import BundleVerifier, export_catalog_dirs, load_node_trust_config, validate_and_verify_bundle
from ..domain.models import CatalogExportReport, Finding, NodeTrustConfig, ValidationOptions
from ..domain.ports import (
    ProviderLookupPort,
    ReadableBundlePort,
    VerificationProvider,
    VerifyOptions,
)

if TYPE_CHECKING:
    from .mcp_stdio import MCPServer


class ODKNClient:
    """Reusable node-scoped factory composing trust config, providers, and anti-rollback state."""

    def __init__(
        self,
        *,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        providers: ProviderLookupPort | Mapping[str, VerificationProvider] | None = None,
        state_dir: str | Path | None = None,
        allow_default_paths: bool = True,
    ) -> None:
        self.min_trust = min_trust or "discovery"
        self.allow_default_paths = allow_default_paths
        self.node_config = (
            node_config
            if node_config is not None
            else load_node_trust_config("", allow_default_paths=allow_default_paths)
        )
        self.providers = providers
        self.state_dir = Path(state_dir) if state_dir is not None else None

    def open(
        self,
        bundle_path: str | Path | ReadableBundlePort,
        *,
        now: datetime | None = None,
    ) -> BundleVerifier:
        """Open and verify a bundle using this client's trust profile and providers."""
        return BundleVerifier(
            bundle_path=bundle_path,
            min_trust=self.min_trust,
            node_config=self.node_config,
            now=now,
            providers=self.providers,
            state_dir=self.state_dir,
            allow_default_paths=self.allow_default_paths,
        )

    def validate(
        self,
        bundle_path: str | Path | ReadableBundlePort,
        *,
        verify: bool = False,
        require_signed: bool = False,
        check_crosswalk: bool = False,
        now: datetime | None = None,
    ) -> list[Finding]:
        """Validate a bundle structurally and optionally verify in a single control-plane pass."""
        verify_opts = (
            VerifyOptions(
                node_config=self.node_config,
                require_signed=require_signed,
                min_trust=self.min_trust,
                now=now,
                providers=self.providers,
                state_dir=self.state_dir,
            )
            if (verify or require_signed)
            else None
        )
        return validate_and_verify_bundle(
            bundle_path,
            ValidationOptions(min_trust=self.min_trust, check_crosswalk=check_crosswalk),
            verify=verify,
            verify_opts=verify_opts,
        )

    def create_mcp_server(
        self,
        bundle_path: str | Path | ReadableBundlePort,
        *,
        now: datetime | None = None,
        err_writer: TextIO | None = None,
    ) -> MCPServer:
        """Create an offline MCPServer bound to this client's trust configuration."""
        from .mcp_stdio import MCPServer as _MCPServer

        return _MCPServer(
            bundle_path=bundle_path,
            min_trust=self.min_trust,
            node_config=self.node_config,
            now=now,
            err_writer=err_writer,
            providers=self.providers,
            state_dir=self.state_dir,
            allow_default_paths=self.allow_default_paths,
        )


    def export_catalog(
        self,
        bundles: str | Path | ReadableBundlePort | Sequence[str | Path | ReadableBundlePort],
        output_dir: str | Path,
        *,
        bundle_slugs: Sequence[str] | None = None,
        min_trust: str | None = None,
        max_tlp: str = "TLP:CLEAR",
        acknowledge_static_exposure: bool = False,
        max_preview_rows: int = 50,
        emit_csv: bool = False,
        allow_empty: bool = False,
        audit_report_path: str | Path | None = None,
        now: str | datetime | None = None,
    ) -> CatalogExportReport:
        """Compile 1..N ODKN bundles into a deterministic static catalog export directory."""
        return export_catalog_dirs(
            bundles,
            output_dir,
            bundle_slugs=bundle_slugs,
            min_trust=min_trust if min_trust is not None else self.min_trust,
            max_tlp=max_tlp,
            acknowledge_static_exposure=acknowledge_static_exposure,
            max_preview_rows=max_preview_rows,
            emit_csv=emit_csv,
            allow_empty=allow_empty,
            node_config=self.node_config,
            providers=self.providers,
            state_dir=self.state_dir,
            allow_default_paths=self.allow_default_paths,
            audit_report_path=audit_report_path,
            now=now,
        )


__all__ = ["ODKNClient"]
