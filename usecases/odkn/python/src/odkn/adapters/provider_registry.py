"""Lazy, allowlisted VerificationProvider registry implementing ProviderLookupPort."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from importlib import metadata
from typing import Any

from ..domain.models import NodeTrustConfig
from ..domain.okf_rules import LOCALPUBKEY_PROVIDER_ID, PROVIDER_ENTRY_POINT_GROUP
from ..domain.ports import VerificationProvider
from .crypto_ed25519 import LocalPubKeyProvider


class ProviderRegistry:
    """Lazy, allowlisted registry for ODKN cryptographic verification providers."""

    def __init__(
        self,
        providers: Mapping[str, VerificationProvider] | None = None,
        *,
        discover_entry_points: bool = True,
        entry_points_fn: Callable[[], Sequence[Any]] | None = None,
    ) -> None:
        self._builtin = LocalPubKeyProvider()
        self._injected: dict[str, VerificationProvider] = {}
        self._loaded: dict[str, VerificationProvider] = {LOCALPUBKEY_PROVIDER_ID: self._builtin}
        self._discover_entry_points = discover_entry_points
        self._entry_points_fn = entry_points_fn

        if providers:
            for pid, prov in providers.items():
                if pid == LOCALPUBKEY_PROVIDER_ID or getattr(prov, "provider_id", None) == LOCALPUBKEY_PROVIDER_ID:
                    raise ValueError(f"cannot shadow reserved built-in provider {LOCALPUBKEY_PROVIDER_ID!r}")
                if not isinstance(prov, VerificationProvider):
                    raise TypeError(f"provider {pid!r} does not implement VerificationProvider protocol")
                if prov.provider_id != pid:
                    raise ValueError(f"provider key {pid!r} mismatches provider_id {prov.provider_id!r}")
                self._injected[pid] = prov

    def _entry_points(self) -> list[Any]:
        if not self._discover_entry_points:
            return []
        if self._entry_points_fn is not None:
            return list(self._entry_points_fn())
        eps = metadata.entry_points()
        return list(eps.select(group=PROVIDER_ENTRY_POINT_GROUP))

    def resolve(self, provider_id: str, node_config: NodeTrustConfig) -> VerificationProvider | None:
        """Resolve a provider lazily; only loads external entry_points enabled in node_config."""
        eps = self._entry_points()
        for ep in eps:
            if ep.name == LOCALPUBKEY_PROVIDER_ID:
                raise ValueError(
                    f"external entry_point cannot shadow reserved provider {LOCALPUBKEY_PROVIDER_ID!r}"
                )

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
