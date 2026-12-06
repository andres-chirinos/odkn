"""Pure in-memory implementations of Driven Port Protocols (zero disk/OS I/O)."""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from odkn.domain.models import NodeTrustConfig, ProviderEvidence
from odkn.domain.okf_rules import (
    DSSE_MEDIA_TYPE,
    LOCALPUBKEY_PROVIDER_ID,
    dsse_pae,
    format_rfc3339_utc,
    parse_timestamp,
)
from odkn.domain.ports import (
    SnapshotCheckResult,
    VerificationContext,
    VerificationProvider,
)


class InMemoryBundleWriter:
    """In-memory AtomicBundleWriterPort capturing written files and modes."""

    def __init__(self, backing_files: dict[str, bytes] | None = None) -> None:
        self.files: dict[str, bytes] = backing_files if backing_files is not None else {}
        self.modes: dict[str, int] = {}

    def _normalize_rel(self, rel_path: str) -> str:
        parts = [p for p in posixpath.normpath(rel_path.lstrip("/")).split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            raise ValueError(f"unsafe relative path: {rel_path!r}")
        return "/".join(parts)

    def write_text_atomic(self, rel_path: str, content: str, *, mode: int = 0o644) -> None:
        clean = self._normalize_rel(rel_path)
        self.files[clean] = content.encode("utf-8")
        self.modes[clean] = mode

    def write_bytes_atomic(self, rel_path: str, data: bytes, *, mode: int = 0o644) -> None:
        clean = self._normalize_rel(rel_path)
        self.files[clean] = bytes(data)
        self.modes[clean] = mode


class InMemorySnapshotStateStore:
    """In-memory SnapshotStateStorePort matching FileLockSnapshotStateStore transaction semantics."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        corrupted_keys: set[str] | None = None,
        lock_contention: bool = False,
    ) -> None:
        self.enabled = enabled
        self.records: dict[str, dict[str, Any]] = {}
        self.corrupted_keys: set[str] = set(corrupted_keys or ())
        self.lock_contention = lock_contention

    @staticmethod
    def key_hash(signer_subject_id: str, bundle_id: str) -> str:
        return hashlib.sha256(f"{signer_subject_id}|{bundle_id}".encode()).hexdigest()

    def verify_and_record(
        self,
        signer_subject_id: str,
        bundle_id: str,
        snapshot: tuple[int, str, datetime] | None,
    ) -> SnapshotCheckResult:
        if not self.enabled or not signer_subject_id or not bundle_id:
            return SnapshotCheckResult(ok=True, subcode="", message="", prior_exists=False)

        if self.lock_contention:
            return SnapshotCheckResult(
                ok=False,
                subcode="SIG_ROLLBACK_DETECTED",
                message="failed to acquire snapshot state lock: simulated contention",
                prior_exists=False,
            )

        khash = self.key_hash(signer_subject_id, bundle_id)
        if khash in self.corrupted_keys:
            return SnapshotCheckResult(
                ok=False,
                subcode="SIG_ROLLBACK_DETECTED",
                message="corrupted snapshot state record",
                prior_exists=True,
            )

        prior_exists = khash in self.records
        if snapshot is None:
            if prior_exists:
                return SnapshotCheckResult(
                    ok=False,
                    subcode="SIG_ROLLBACK_DETECTED",
                    message="missing required snapshot.sig.json after prior snapshot state was recorded",
                    prior_exists=True,
                )
            return SnapshotCheckResult(ok=True, subcode="", message="", prior_exists=False)

        generation, snapshot_sha256, now = snapshot
        norm_sha = snapshot_sha256.lower()
        if prior_exists:
            prev = self.records[khash]
            prev_gen = int(prev["generation"])
            prev_sha = str(prev["snapshot_sha256"]).lower()
            if generation < prev_gen:
                return SnapshotCheckResult(
                    ok=False,
                    subcode="SIG_ROLLBACK_DETECTED",
                    message=f"snapshot rollback detected: generation {generation} < {prev_gen}",
                    prior_exists=True,
                )
            if generation == prev_gen and prev_sha and prev_sha != norm_sha:
                return SnapshotCheckResult(
                    ok=False,
                    subcode="SIG_ROLLBACK_DETECTED",
                    message=f"snapshot equivocation detected at generation {generation}",
                    prior_exists=True,
                )

        self.records[khash] = {
            "bundle_id": bundle_id,
            "signer_subject_id": signer_subject_id,
            "generation": generation,
            "snapshot_sha256": norm_sha,
            "updated_at": format_rfc3339_utc(now),
        }
        return SnapshotCheckResult(ok=True, subcode="", message="", prior_exists=prior_exists)


class StaticRevisionProbe:
    """Deterministic GitRevisionProbePort returning a fixed SHA."""

    def __init__(self, sha: str = "a" * 64) -> None:
        self._sha = sha

    def probe_main_sha(self) -> str:
        return self._sha


class StubVerificationProvider:
    """Pure-HMAC/deterministic DSSE VerificationProvider for zero-cryptography unit tests."""

    def __init__(
        self,
        provider_id: str = LOCALPUBKEY_PROVIDER_ID,
        *,
        verify_fn: Callable[[dict[str, Any], VerificationContext], list[ProviderEvidence]] | None = None,
    ) -> None:
        self.provider_id = provider_id
        self._verify_fn = verify_fn

    @staticmethod
    def make_hmac_signer(key_id: str = "ed25519:" + "11" * 32) -> Callable[[bytes], tuple[str, str]]:
        def _sign(pae: bytes) -> tuple[str, str]:
            mac = hashlib.sha256(key_id.encode("utf-8") + b":" + pae).digest()
            return key_id, base64.b64encode(mac).decode("ascii")

        return _sign

    def can_verify(self, entry: dict[str, Any]) -> bool:
        prov_id = str(entry.get("provider_id") or LOCALPUBKEY_PROVIDER_ID)
        if self._verify_fn is not None:
            return prov_id == self.provider_id
        return prov_id == self.provider_id and entry.get("mediaType") == DSSE_MEDIA_TYPE

    def verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]:
        if self._verify_fn is not None:
            return self._verify_fn(entry, ctx)
        env = entry.get("envelope")
        if not isinstance(env, dict):
            return [ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", "missing envelope")]
        try:
            pt = str(env.get("payloadType") or "")
            payload = base64.b64decode(str(env.get("payload") or ""), validate=True)
            stmt = json.loads(payload.decode("utf-8"))
        except Exception as exc:
            return [ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", str(exc))]

        pae = dsse_pae(pt, payload)
        pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
        valid_until = parse_timestamp(pred.get("expires_at"))
        out: list[ProviderEvidence] = []
        for sig_obj in env.get("signatures") or []:
            kid = str(sig_obj.get("keyid") or "")
            expected_mac = base64.b64encode(
                hashlib.sha256(kid.encode("utf-8") + b":" + pae).digest()
            ).decode("ascii")
            if sig_obj.get("sig") != expected_mac:
                out.append(
                    ProviderEvidence(stmt, None, "invalid", valid_until, "SIG_INVALID_CRYPTO", "bad stub mac")
                )
            elif kid in ctx.provider_config.revoked:
                out.append(
                    ProviderEvidence(stmt, kid, "revoked", valid_until, "SIG_REVOKED_OR_SUSPENDED", "revoked")
                )
            else:
                out.append(ProviderEvidence(stmt, kid, "valid", valid_until))
        return out


class InMemoryProviderLookup:
    """In-memory ProviderLookupPort supporting built-in stub and fault injection."""

    def __init__(
        self,
        providers: Mapping[str, VerificationProvider] | None = None,
        *,
        collision_ids: set[str] | None = None,
        raise_unexpected: set[str] | None = None,
    ) -> None:
        self._providers: dict[str, VerificationProvider] = {
            LOCALPUBKEY_PROVIDER_ID: StubVerificationProvider(LOCALPUBKEY_PROVIDER_ID),
        }
        if providers:
            self._providers.update(providers)
        self._collision_ids = set(collision_ids or ())
        self._raise_unexpected = set(raise_unexpected or ())

    def resolve(self, provider_id: str, node_config: NodeTrustConfig) -> VerificationProvider | None:
        if provider_id in self._collision_ids:
            raise ValueError(f"provider collision for {provider_id!r}")
        if provider_id in self._raise_unexpected:
            raise RuntimeError(f"unexpected lookup error for {provider_id!r}")
        if provider_id == LOCALPUBKEY_PROVIDER_ID:
            return self._providers.get(LOCALPUBKEY_PROVIDER_ID)
        ov = node_config.providers.get(provider_id)
        if ov is None or not ov.enabled:
            return None
        return self._providers.get(provider_id)
