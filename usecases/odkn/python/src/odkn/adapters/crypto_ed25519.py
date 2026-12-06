"""Ed25519 DSSE v1.0 cryptographic provider, signing callables, and PKCS#8 PEM key loaders."""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from ..domain.models import ProviderEvidence
from ..domain.okf_rules import (
    DSSE_MEDIA_TYPE,
    LOCALPUBKEY_PROVIDER_ID,
    dsse_pae,
    parse_timestamp,
)
from ..domain.ports import Ed25519SignFn, VerificationContext


def ed25519_key_id(private_key: Ed25519PrivateKey) -> str:
    """Derive canonical localpubkey key_id (`ed25519:<64-hex>`) from an Ed25519 private key."""
    pub_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return f"ed25519:{pub_raw.hex()}"


def make_ed25519_signer(private_key: Ed25519PrivateKey, key_id: str = "") -> Ed25519SignFn:
    """Bind an Ed25519PrivateKey into a pure Ed25519SignFn returning `(key_id, base64_sig)`."""
    resolved_kid = key_id or ed25519_key_id(private_key)

    def _sign(pae_bytes: bytes) -> tuple[str, str]:
        sig = private_key.sign(pae_bytes)
        return resolved_kid, base64.b64encode(sig).decode("ascii")

    return _sign


def load_ed25519_private_key_pem(raw_pem: bytes, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    """Load a PKCS#8 PEM Ed25519 private key (raises TypeError when encrypted and passphrase is None)."""
    key = load_pem_private_key(raw_pem, password=passphrase)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("only Ed25519 PKCS#8 private keys are supported")
    return key


def ed25519_public_pem_to_kid(raw_pem: bytes) -> str:
    """Convert an Ed25519 SubjectPublicKeyInfo PEM into `ed25519:<64-hex>`."""
    key = load_pem_public_key(raw_pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("only Ed25519 public keys are supported")
    return f"ed25519:{key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()}"


class LocalPubKeyProvider:
    """Reserved built-in Ed25519 DSSE v1.0 verification provider."""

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
            return [
                ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", f"invalid DSSE payload: {exc}")
            ]

        if not isinstance(stmt, dict):
            return [
                ProviderEvidence(None, None, "invalid", None, "SIG_INVALID_CRYPTO", "DSSE payload is not a JSON object")
            ]

        pae = dsse_pae(pt, payload_bytes)
        prov_override = ctx.provider_config
        predicate = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
        valid_until = parse_timestamp(predicate.get("expires_at"))

        evidences: list[ProviderEvidence] = []
        for sig_obj in sigs:
            if not isinstance(sig_obj, dict):
                evidences.append(
                    ProviderEvidence(stmt, None, "invalid", valid_until, "SIG_INVALID_CRYPTO", "invalid signature object")
                )
                continue
            key_id = str(sig_obj.get("keyid") or "")
            try:
                sig_bytes = base64.b64decode(str(sig_obj.get("sig") or ""), validate=True)
            except Exception as exc:
                evidences.append(
                    ProviderEvidence(
                        stmt, None, "invalid", valid_until, "SIG_INVALID_CRYPTO", f"invalid signature base64: {exc}"
                    )
                )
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
                evidences.append(
                    ProviderEvidence(
                        stmt,
                        None,
                        "invalid",
                        valid_until,
                        "SIG_INVALID_CRYPTO",
                        f"Ed25519 signature verification failed for keyid {key_id!r}",
                    )
                )
                continue

            if matched_key in prov_override.revoked:
                evidences.append(
                    ProviderEvidence(
                        stmt,
                        matched_key,
                        "revoked",
                        valid_until,
                        "SIG_REVOKED_OR_SUSPENDED",
                        f"signing key {matched_key!r} is revoked",
                    )
                )
                continue

            evidences.append(
                ProviderEvidence(
                    statement=stmt,
                    subject_id=matched_key,
                    raw_status="valid",
                    valid_until=valid_until,
                )
            )

        return evidences
