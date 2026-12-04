"""Offline MCP stdio JSON-RPC 2.0 server delegating 100% to BundleVerifier (zero duplication)."""

from __future__ import annotations

import copy
import json
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from .models import ODKN_VERSION, NodeTrustConfig
from .okf import BundleFS
from .providers import ProviderRegistry, VerificationProvider
from .verifier import BundleVerifier

UNIFORM_MCP_ERROR_MESSAGE = "resource unavailable or unauthorized"
MCP_CONCEPT_PROFILES_MAX_BYTES = 32 << 10


def _truncate_report_profiles(report_dict: dict[str, Any], max_bytes: int = MCP_CONCEPT_PROFILES_MAX_BYTES) -> dict[str, Any]:
    """Enforce aggregate observed_profile byte budget on a copy for MCP get_concept."""
    obs = report_dict.get("observed_attestation")
    if not isinstance(obs, dict) or not isinstance(obs.get("distributions"), list):
        return report_dict
    out = copy.deepcopy(report_dict)
    out_obs = out["observed_attestation"]
    used = 0
    truncated = False
    for dist in out_obs["distributions"]:
        if not isinstance(dist, dict) or dist.get("observed_profile") is None:
            continue
        size = len(json.dumps(dist["observed_profile"], separators=(",", ":")).encode("utf-8"))
        if used + size > max_bytes:
            dist["observed_profile"] = None
            truncated = True
        else:
            used += size
    if truncated:
        out_obs["observed_profiles_truncated"] = True
    return out


class MCPServer:
    """Thin JSON-RPC 2.0 MCP stdio transport over BundleVerifier with anti-oracle & TLP signaling."""

    def __init__(
        self,
        bundle_path: str | Path | BundleFS,
        min_trust: str = "discovery",
        node_config: NodeTrustConfig | None = None,
        now: datetime | None = None,
        err_writer: TextIO | None = None,
        *,
        providers: ProviderRegistry | Mapping[str, VerificationProvider] | None = None,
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

    def _is_uniform_error_mode(self) -> bool:
        return (self.verifier.min_trust not in ("", "discovery")) or self.verifier.bundle_restricted

    def _format_error(self, tool_name: str, concept_id: str, detail: str) -> str:
        if self.err_writer is not None:
            self.err_writer.write(f"odkn-mcp {tool_name}({concept_id!r}): {detail}\n")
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
                "restricted": self.verifier.bundle_restricted,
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
                    {"name": "list_concepts", "description": "List concepts passing --min-trust and fail-closed checks"},
                    {"name": "get_concept", "description": "Get concept content, trust report, TLP, and degraded_layers"},
                    {"name": "get_trust_report", "description": "Get offline cryptographic trust report"},
                    {"name": "get_access_descriptor", "description": "Get verified Layer 2 access descriptor"},
                    {"name": "get_governance_hint", "description": "Get verified Layer 3 governance hint (non-authoritative)"},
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
                except PermissionError as exc:
                    resp["error"] = {"code": -32000, "message": self._format_error(name, cid, str(exc))}
                    return resp
                if name == "get_trust_report":
                    resp["result"] = rep.to_dict()
                else:
                    resp["result"] = {
                        "report": _truncate_report_profiles(rep.to_dict()),
                        "body": body,
                        "degraded_layers": dict(item.degraded_layers),
                        "tlp": item.effective_tlp,
                        "restricted": item.restricted,
                        "allow_external_llm_context": item.allow_external_llm,
                    }
                return resp

            if name == "get_access_descriptor":
                plan = self.verifier.verify_concept(cid)
                if not plan.ok or plan.access_descriptor is None:
                    detail = plan.error or f"concept {cid!r} has no verified access descriptor"
                    resp["error"] = {"code": -32000, "message": self._format_error(name, cid, detail)}
                else:
                    resp["result"] = {
                        "descriptor": plan.access_descriptor,
                        "concept_report": plan.concept_report.to_dict() if plan.concept_report else None,
                        "access_report": plan.access_report.to_dict() if plan.access_report else None,
                    }
                return resp

            if name == "get_governance_hint":
                plan = self.verifier.verify_concept(cid)
                if not plan.ok or plan.governance_hint is None:
                    detail = plan.error or f"concept {cid!r} has no verified governance hint"
                    resp["error"] = {"code": -32000, "message": self._format_error(name, cid, detail)}
                else:
                    resp["result"] = {
                        "hint": plan.governance_hint,
                        "concept_report": plan.concept_report.to_dict() if plan.concept_report else None,
                        "policy_report": plan.policy_report.to_dict() if plan.policy_report else None,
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
            except json.JSONDecodeError:
                continue
            if not isinstance(req, dict):
                continue
            resp = self.handle_request(req)
            w.write(json.dumps(resp) + "\n")
            w.flush()
