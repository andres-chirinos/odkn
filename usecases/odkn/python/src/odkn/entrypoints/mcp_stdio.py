"""Offline MCP stdio JSON-RPC 2.0 driving entrypoint over BundleVerifier with anti-oracle signaling."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from .._wiring import BundleVerifier, default_contract_registry, synthesize_concept_schema_markdown
from ..domain.drift_rules import MCP_CONCEPT_PROFILES_MAX_BYTES, truncate_report_profiles
from ..domain.models import (
    ODKN_VERSION,
    ContractField,
    ContractParseError,
    NodeTrustConfig,
)
from ..domain.ports import (
    ProviderLookupPort,
    ReadableBundlePort,
    VerificationProvider,
)
from ..domain.schema_markdown import (
    CONTRACT_MAX_BYTES,
    MCP_SCHEMA_MARKDOWN_MAX_BYTES,
    MCP_SCHEMA_MARKDOWN_MAX_FIELDS,
    cap_schema_markdown_rows,
)

UNIFORM_MCP_ERROR_MESSAGE = "resource unavailable or unauthorized"


class MCPServer:
    """Thin JSON-RPC 2.0 MCP stdio transport over BundleVerifier with session-wide anti-oracle masking."""

    def __init__(
        self,
        bundle_path: str | Path | ReadableBundlePort,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        now: datetime | None = None,
        err_writer: TextIO | None = None,
        *,
        providers: ProviderLookupPort | Mapping[str, VerificationProvider] | None = None,
        state_dir: str | Path | None = None,
        allow_default_paths: bool = True,
    ) -> None:
        self.verifier = BundleVerifier(
            bundle_path=bundle_path,
            min_trust=min_trust,
            node_config=node_config,
            now=now,
            providers=providers,
            state_dir=state_dir,
            allow_default_paths=allow_default_paths,
        )
        if self.verifier.index_sig_invalid:
            raise ValueError("bundle rejected fail-closed: INDEX_SIG_INVALID")
        if self.verifier.snapshot_invalid:
            raise ValueError("bundle rejected fail-closed: SNAPSHOT_INVALID")
        self.err_writer = err_writer
        self._contract_registry = default_contract_registry()
        self._contract_field_cache: dict[tuple[str, str], tuple[str, list[ContractField]]] = {}

    def _cap_schema_markdown_rows(
        self,
        markdown: str,
        max_bytes: int = MCP_SCHEMA_MARKDOWN_MAX_BYTES,
    ) -> tuple[str, bool]:
        return cap_schema_markdown_rows(markdown, max_bytes=max_bytes)

    def _is_uniform_error_mode(self) -> bool:
        return (
            (self.verifier.min_trust not in ("", "discovery"))
            or self.verifier.bundle_restricted
            or self.verifier.has_restricted_concepts
        )

    def _format_error(self, tool_name: str, concept_id: str, detail: str, *, req_id: Any = None) -> str:
        if self.err_writer is not None:
            self.err_writer.write(f"odkn-mcp [id={req_id!r}] {tool_name}({concept_id!r}): {detail}\n")
        if self._is_uniform_error_mode():
            return UNIFORM_MCP_ERROR_MESSAGE
        return detail

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        resp: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id}

        if method == "initialize":
            odkn_caps: dict[str, Any] = {
                "bundle_tlp_ceiling": self.verifier.bundle_tlp_ceiling,
                "restricted": bool(self.verifier.bundle_restricted or self.verifier.has_restricted_concepts),
                "snapshot_valid_end": self.verifier.snapshot_valid_end,
            }
            if self.verifier.drift_heartbeat_at is not None:
                odkn_caps["drift_heartbeat_at"] = self.verifier.drift_heartbeat_at
            if self.verifier.drift_git_main_sha is not None:
                odkn_caps["drift_git_main_sha"] = self.verifier.drift_git_main_sha
            resp["result"] = {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "odkn-mcp", "version": ODKN_VERSION},
                "capabilities": {
                    "tools": {},
                    "experimental": {"odkn": odkn_caps},
                },
            }
            return resp

        if method == "tools/list":
            resp["result"] = {
                "tools": [
                    {
                        "name": "list_concepts",
                        "description": "List concepts passing --min-trust and fail-closed checks",
                    },
                    {
                        "name": "get_concept",
                        "description": "Get concept content, trust report, TLP, and degraded_layers",
                    },
                    {
                        "name": "get_trust_report",
                        "description": "Get offline cryptographic trust report",
                    },
                    {
                        "name": "get_access_descriptor",
                        "description": "Get verified Layer 2 access descriptor",
                    },
                    {
                        "name": "get_governance_hint",
                        "description": "Get verified Layer 3 governance hint (non-authoritative)",
                    },
                    {
                        "name": "get_schema_markdown",
                        "description": "Get sanitized Markdown schema table synthesized from local data contracts",
                    },
                ]
            }
            return resp

        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            cid = str(args.get("concept_id") or "")

            if name == "list_concepts":
                resp["result"] = {"concepts": self.verifier.list_concepts()}
                return resp

            if name in ("get_concept", "get_trust_report"):
                try:
                    rep, body, item = self.verifier.get_concept_body(cid)
                except (PermissionError, KeyError, ValueError, OSError) as exc:
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, str(exc), req_id=req_id),
                    }
                    return resp
                if name == "get_trust_report":
                    resp["result"] = rep.to_dict()
                else:
                    resp["result"] = {
                        "report": truncate_report_profiles(
                            rep.to_dict(),
                            max_bytes=MCP_CONCEPT_PROFILES_MAX_BYTES,
                        ),
                        "body": body,
                        "degraded_layers": dict(item.degraded_layers),
                        "tlp": item.effective_tlp,
                        "restricted": item.restricted,
                        "allow_external_llm_context": item.allow_external_llm_context,
                    }
                return resp

            if name == "get_access_descriptor":
                try:
                    plan = self.verifier.verify_concept(cid)
                except (PermissionError, KeyError, ValueError, OSError) as exc:
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, str(exc), req_id=req_id),
                    }
                    return resp
                if not plan.ok or plan.access_descriptor is None:
                    detail = plan.error or f"concept {cid!r} has no verified access descriptor"
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, detail, req_id=req_id),
                    }
                else:
                    resp["result"] = {
                        "descriptor": plan.access_descriptor,
                        "concept_report": plan.concept_report.to_dict() if plan.concept_report else None,
                        "access_report": plan.access_report.to_dict() if plan.access_report else None,
                    }
                return resp

            if name == "get_governance_hint":
                try:
                    plan = self.verifier.verify_concept(cid)
                except (PermissionError, KeyError, ValueError, OSError) as exc:
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, str(exc), req_id=req_id),
                    }
                    return resp
                if not plan.ok or plan.governance_hint is None:
                    detail = plan.error or f"concept {cid!r} has no verified governance hint"
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, detail, req_id=req_id),
                    }
                else:
                    resp["result"] = {
                        "hint": plan.governance_hint,
                        "concept_report": plan.concept_report.to_dict() if plan.concept_report else None,
                        "policy_report": plan.policy_report.to_dict() if plan.policy_report else None,
                    }
                return resp

            if name == "get_schema_markdown":
                try:
                    _rep, _body, item = self.verifier.get_concept_body(cid)
                except (PermissionError, KeyError, ValueError, OSError) as exc:
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, str(exc), req_id=req_id),
                    }
                    return resp

                require_verified = self.verifier.min_trust not in ("", "discovery")

                def _asset_reader(rel_path: str) -> bytes:
                    if require_verified or rel_path in item.verified_hashes:
                        return self.verifier.read_verified_asset(cid, rel_path)
                    return self.verifier.bundle.read_bytes(rel_path, max_bytes=CONTRACT_MAX_BYTES)

                try:
                    md, truncated, sec = synthesize_concept_schema_markdown(
                        self.verifier.bundle,
                        item,
                        self.verifier.list_servable_entries(),
                        self._contract_registry,
                        asset_reader=_asset_reader,
                        field_cache=self._contract_field_cache,
                        require_verified=require_verified,
                        max_fields=MCP_SCHEMA_MARKDOWN_MAX_FIELDS,
                    )
                    md, byte_truncated = self._cap_schema_markdown_rows(md)
                    truncated = truncated or byte_truncated
                except (PermissionError, KeyError, ValueError, OSError, ContractParseError) as exc:
                    resp["error"] = {
                        "code": -32000,
                        "message": self._format_error(name, cid, str(exc), req_id=req_id),
                    }
                    return resp

                resp["result"] = {
                    "concept_id": cid,
                    "markdown": md,
                    "derived": True,
                    "signed": False,
                    "truncated": truncated,
                    "tlp": sec.effective_tlp,
                    "restricted": sec.restricted,
                    "allow_external_llm_context": sec.allow_external_llm_context,
                }
                return resp

            resp["error"] = {"code": -32601, "message": "unknown tool"}
            return resp

        resp["error"] = {"code": -32601, "message": "method not found"}
        return resp

    def serve_stdio(self, r: TextIO = sys.stdin, w: TextIO = sys.stdout) -> None:
        for line in r:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                if self.err_writer is not None:
                    self.err_writer.write(f"odkn-mcp malformed JSON line ignored: {exc}\n")
                continue
            if not isinstance(req, dict):
                if self.err_writer is not None:
                    self.err_writer.write("odkn-mcp non-object JSON frame ignored\n")
                continue
            resp = self.handle_request(req)
            w.write(json.dumps(resp) + "\n")
            w.flush()


__all__ = [
    "MCPServer",
    "MCP_CONCEPT_PROFILES_MAX_BYTES",
    "MCP_SCHEMA_MARKDOWN_MAX_BYTES",
    "MCP_SCHEMA_MARKDOWN_MAX_FIELDS",
    "UNIFORM_MCP_ERROR_MESSAGE",
]
