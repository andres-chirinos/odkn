"""Extensible cryptographic verification provider contracts and lazy registry."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from importlib import metadata
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .models import NodeProviderOverride, NodeTrustConfig
from .okf import BundleFS, parse_timestamp

LOCALPUBKEY_PROVIDER_ID = "localpubkey"
PROVIDER_ENTRY_POINT_GROUP = "odkn.providers"
DSSE_MEDIA_TYPE = "application/vnd.dsse.envelope.v1+json"


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSE v1.0 Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return f"DSSEv1 {len(pt_bytes)} {payload_type} {len(payload)} ".encode() + payload


@dataclass(frozen=True)
class VerificationContext:
    """Read-only context passed to VerificationProvider.verify()."""

    node_config: NodeTrustConfig
    provider_config: NodeProviderOverride
    config: MappingProxyType[str, Any]
    now: datetime
    bundle: BundleFS


@dataclass(frozen=True)
class ProviderEvidence:
    """Raw cryptographic evidence returned by a provider without node-authority claims."""

    statement: dict[str, Any] | None
    subject_id: str | None
    raw_status: Literal["valid", "invalid", "expired", "revoked", "error"]
    valid_until: datetime | None = None
    error_subcode: str | None = None
    error_message: str | None = None


@runtime_checkable
class VerificationProvider(Protocol):
    """Protocol implemented by built-in and entry_point cryptographic providers."""

    provider_id: str

    def can_verify(self, entry: dict[str, Any]) -> bool: ...

    def verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]: ...


class LocalPubKeyProvider:
    """Reserved built-in Ed25519 DSSE v1.0 provider."""

    provider_id: str = LOCALPUBKEY_PROVIDER_ID

    def can_verify(self, entry: dict[str, Any]) -> bool:
        prov_id = str(entry.get("provider_id") or LOCALPUBKEY_PROVIDER_ID)
        return prov_id == LOCALPUBKEY_PROVIDER_ID and entry.get("mediaType") == DSSE_MEDIA_TYPE

    def verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]:
        envelope = entry.get("envelope")
        if not isinstance(envelope, dict):
            return [ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", "missing DSSE envelope")]
        pt = str(envelope.get("payloadType") or "")
        b64_payload = str(envelope.get("payload") or "")
        sigs = envelope.get("signatures")
        if not pt or not b64_payload or not isinstance(sigs, list) or not sigs:
            return [ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", "incomplete DSSE envelope")]

        try:
            payload_bytes = base64.b64decode(b64_payload, validate=True)
            stmt = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            return [ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", f"invalid DSSE payload: {exc}")]

        if not isinstance(stmt, dict):
            return [ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", "DSSE payload is not a JSON object")]

        pae = dsse_pae(pt, payload_bytes)
        prov_override = ctx.provider_config
        predicate = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
        valid_until = parse_timestamp(predicate.get("expires_at"))

        evidences: list[ProviderEvidence] = []
        for sig_obj in sigs:
            if not isinstance(sig_obj, dict):
                evidences.append(ProviderEvidence(stmt, None, "invalid", valid_until, "SIG_INVALID_CRYPTO", "invalid signature object"))
                continue
            key_id = str(sig_obj.get("keyid") or "")
            try:
                sig_bytes = base64.b64decode(str(sig_obj.get("sig") or ""), validate=True)
            except Exception as exc:
                evidences.append(ProviderEvidence(stmt, None, "invalid", valid_until, "SIG_INVALID_CRYPTO", f"invalid signature base64: {exc}"))
                continue

            candidate_keys: list[str] = []
            if prov_override.enabled:
                candidate_keys.extend(prov_override.public_keys)
            if key_id.startswith("ed25519:") and key_id not in candidate_keys:
                candidate_keys.append(key_id)

            matched_key = ""
            for k in candidate_keys:
                if not k.startswith("ed25519:"):
                    continue
                try:
                    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(k[len("ed25519:") :]))
                    pub.verify(sig_bytes, pae)
                    matched_key = k
                    break
                except (ValueError, InvalidSignature):
                    continue

            if not matched_key:
                evidences.append(ProviderEvidence(
                    stmt, None, "invalid", valid_until, "SIG_INVALID_CRYPTO",
                    f"Ed25519 signature verification failed for keyid {key_id!r}",
                ))
                continue

            if matched_key in prov_override.revoked:
                evidences.append(ProviderEvidence(
                    stmt, matched_key, "revoked", valid_until, "SIG_REVOKED_OR_SUSPENDED",
                    f"signing key {matched_key!r} is revoked",
                ))
                continue

            evidences.append(ProviderEvidence(
                statement=stmt,
                subject_id=matched_key,
                raw_status="valid",
                valid_until=valid_until,
            ))

        return evidences


class ProviderRegistry:
    """Lazy, allowlisted registry for ODKN cryptographic verification providers."""

    def __init__(
        self,
        providers: Mapping[str, VerificationProvider] | None = None,
        *,
        discover_entry_points: bool = True,
    ) -> None:
        self._builtin = LocalPubKeyProvider()
        self._injected: dict[str, VerificationProvider] = {}
        self._loaded: dict[str, VerificationProvider] = {LOCALPUBKEY_PROVIDER_ID: self._builtin}
        self._discover_entry_points = discover_entry_points

        if providers:
            for pid, prov in providers.items():
                if pid == LOCALPUBKEY_PROVIDER_ID or getattr(prov, "provider_id", None) == LOCALPUBKEY_PROVIDER_ID:
                    raise ValueError(f"cannot shadow reserved built-in provider {LOCALPUBKEY_PROVIDER_ID!r}")
                if not isinstance(prov, VerificationProvider):
                    raise TypeError(f"provider {pid!r} does not implement VerificationProvider protocol")
                if prov.provider_id != pid:
                    raise ValueError(f"provider key {pid!r} mismatches provider_id {prov.provider_id!r}")
                self._injected[pid] = prov

    def _entry_points(self) -> list[metadata.EntryPoint]:
        if not self._discover_entry_points:
            return []
        eps = metadata.entry_points()
        return list(eps.select(group=PROVIDER_ENTRY_POINT_GROUP))

    def resolve(self, provider_id: str, node_config: NodeTrustConfig) -> VerificationProvider | None:
        """Resolve a provider lazily; only loads external entry_points enabled in node_config."""
        eps = self._entry_points()
        for ep in eps:
            if ep.name == LOCALPUBKEY_PROVIDER_ID:
                raise ValueError(f"external entry_point cannot shadow reserved provider {LOCALPUBKEY_PROVIDER_ID!r}")

        if provider_id == LOCALPUBKEY_PROVIDER_ID:
            return self._builtin

        prov_cfg = node_config.providers.get(provider_id)
        if prov_cfg is None or not prov_cfg.enabled:
            return None

        if provider_id in self._injected:
            return self._injected[provider_id]

        if provider_id in self._loaded:
            return self._loaded[provider_id]

        matches = [ep for ep in eps if ep.name == provider_id]
        if len(matches) > 1:
            raise ValueError(f"duplicate entry_points registered for provider_id {provider_id!r}")
        if not matches:
            return None

        loaded_obj = matches[0].load()
        if isinstance(loaded_obj, VerificationProvider):
            instance = loaded_obj
        elif callable(loaded_obj):
            instance = loaded_obj()
        else:
            raise TypeError(f"entry_point {provider_id!r} did not return a VerificationProvider or factory")

        if not isinstance(instance, VerificationProvider):
            raise TypeError(f"loaded provider {provider_id!r} does not implement VerificationProvider protocol")
        if instance.provider_id != provider_id:
            raise ValueError(f"loaded provider_id {instance.provider_id!r} does not match entry_point {provider_id!r}")

        self._loaded[provider_id] = instance
        return instance
