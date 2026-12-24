"""The registry. Adding a format means adding an adapter, nothing else."""

from __future__ import annotations

from . import hmac_chain, jcs_ed25519, nti_receipt, sorted_json
from .base import ACCEPT, REJECT, UNDECIDABLE, UNSUPPORTED, Adapter, Result


def registry():
    """Every verifier this suite can run, in a stable order."""
    return [
        sorted_json.Ed25519Adapter(),
        sorted_json.StrictOrderAdapter(),
        sorted_json.LegacyEd25519Adapter(),
        sorted_json.LegacyStrictOrderAdapter(),
        jcs_ed25519.Ed25519Adapter(),
        hmac_chain.HmacChainAdapter(),
        nti_receipt.PythonVerifier(),
        nti_receipt.TypescriptVerifier(),
    ]


def by_format(adapters=None):
    grouped: dict[str, list[Adapter]] = {}
    for adapter in adapters if adapters is not None else registry():
        grouped.setdefault(adapter.format, []).append(adapter)
    return grouped


__all__ = [
    "ACCEPT",
    "REJECT",
    "UNDECIDABLE",
    "UNSUPPORTED",
    "Adapter",
    "Result",
    "by_format",
    "registry",
]
