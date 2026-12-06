# odkn-legacy-shim
"""Backward-compatible re-export shim for odkn.providers."""

from .adapters.crypto_ed25519 import LocalPubKeyProvider
from .adapters.provider_registry import ProviderRegistry
from .domain.models import ProviderEvidence
from .domain.okf_rules import (
    DSSE_MEDIA_TYPE,
    LOCALPUBKEY_PROVIDER_ID,
    PROVIDER_ENTRY_POINT_GROUP,
    dsse_pae,
)
from .domain.ports import VerificationContext, VerificationProvider

__all__ = [
    "DSSE_MEDIA_TYPE",
    "LOCALPUBKEY_PROVIDER_ID",
    "LocalPubKeyProvider",
    "PROVIDER_ENTRY_POINT_GROUP",
    "ProviderEvidence",
    "ProviderRegistry",
    "VerificationContext",
    "VerificationProvider",
    "dsse_pae",
]
