"""Adapter registry for Web3 Hunter."""

from __future__ import annotations

from typing import Any

from .base import AuditAdapter, UnsupportedAdapterError
from .chia_node import CHIA_NODE
from .evm_foundry import EVM_FOUNDRY
from .generic_source import GENERIC_SOURCE


ADAPTERS: dict[str, AuditAdapter] = {
    EVM_FOUNDRY.adapter_id: EVM_FOUNDRY,
    CHIA_NODE.adapter_id: CHIA_NODE,
    GENERIC_SOURCE.adapter_id: GENERIC_SOURCE,
}


def available_adapters() -> tuple[AuditAdapter, ...]:
    return tuple(ADAPTERS[key] for key in sorted(ADAPTERS))


def resolve_adapter(manifest: dict[str, Any]) -> AuditAdapter:
    explicit = str(manifest.get("adapter") or "").strip()
    if explicit:
        adapter = ADAPTERS.get(explicit)
        if adapter is None:
            raise UnsupportedAdapterError(
                f"adapter {explicit!r} is not installed; available adapters: "
                f"{', '.join(sorted(ADAPTERS))}"
            )
    elif manifest.get("chain") == "evm":
        # Backward compatibility for manifests created before adapters existed.
        adapter = EVM_FOUNDRY
    else:
        raise UnsupportedAdapterError(
            f"no installed adapter supports chain={manifest.get('chain')!r}; "
            f"available adapters: {', '.join(sorted(ADAPTERS))}"
        )
    adapter.validate_manifest(manifest)
    return adapter


__all__ = [
    "ADAPTERS", "AuditAdapter", "EVM_FOUNDRY", "CHIA_NODE", "GENERIC_SOURCE", "UnsupportedAdapterError",
    "available_adapters", "resolve_adapter",
]
