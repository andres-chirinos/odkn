"""Composable ODKNClient session factory for downstream SDKs (e.g. odkn-bolivia, datamesh-sdk)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import TextIO

from .attestation import VerifyOptions, load_node_trust_config, verify_bundle_fs
from .mcp_server import MCPServer
from .models import Finding, NodeTrustConfig, sort_findings
from .okf import BundleFS
from .packager import open_bundle
from .providers import ProviderRegistry, VerificationProvider
from .validator import ValidationOptions, validate_bundle_fs
from .verifier import BundleVerifier


class ODKNClient:
    """Reusable node-scoped factory composing trust config, providers, and anti-rollback state."""

    def __init__(
        self,
        *,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        providers: ProviderRegistry | Mapping[str, VerificationProvider] | None = None,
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
        bundle_path: str | Path | BundleFS,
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
        bundle_path: str | Path | BundleFS,
        *,
        verify: bool = False,
        require_signed: bool = False,
        check_crosswalk: bool = False,
        now: datetime | None = None,
    ) -> list[Finding]:
        """Validate a bundle structurally and optionally run offline cryptographic verification."""
        bfs = bundle_path if isinstance(bundle_path, BundleFS) else open_bundle(bundle_path)
        findings = validate_bundle_fs(
            bfs,
            ValidationOptions(min_trust=self.min_trust, check_crosswalk=check_crosswalk),
        )
        if verify or require_signed:
            vres = verify_bundle_fs(
                bfs,
                VerifyOptions(
                    node_config=self.node_config,
                    require_signed=require_signed,
                    min_trust=self.min_trust,
                    now=now,
                    providers=self.providers,
                    state_dir=self.state_dir,
                ),
            )
            findings.extend(vres.bundle_findings)
            for rep in vres.reports.values():
                findings.extend(rep.diagnostics)
            for rep in vres.access_reports.values():
                findings.extend(rep.diagnostics)
            for rep in vres.policy_reports.values():
                findings.extend(rep.diagnostics)
        return sort_findings(findings)

    def create_mcp_server(
        self,
        bundle_path: str | Path | BundleFS,
        *,
        now: datetime | None = None,
        err_writer: TextIO | None = None,
    ) -> MCPServer:
        """Create an offline MCPServer bound to this client's trust configuration."""
        return MCPServer(
            bundle_path=bundle_path,
            min_trust=self.min_trust,
            node_config=self.node_config,
            now=now,
            err_writer=err_writer,
            providers=self.providers,
            state_dir=self.state_dir,
            allow_default_paths=self.allow_default_paths,
        )
