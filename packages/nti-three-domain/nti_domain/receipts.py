"""Building receipts, through the code that already exists.

Nothing here re-implements signing, canonicalisation or the Merkle recipe. The
three domains call `nti_receipt.build_v4` and `nti_algorithms.signer`, which are
the same functions the published interop vectors are generated with, so a
receipt from a demonstration and a receipt from the conformance suite are the
same kind of object.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[3]
_ADC = _REPO / "integrations" / "agentic-datacenter"
if str(_ADC) not in sys.path:
    sys.path.insert(0, str(_ADC))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402

canonical_bytes = nti_receipt.canonical_bytes
sha256_hex = nti_receipt.sha256_hex


def digest_of_effect(effect: Any) -> str:
    """The digest a receipt commits to for one operation's effect."""
    return sha256_hex(canonical_bytes(effect))


def signer_for(key, algorithm: str | None = None):
    return nti_algorithms.signer(key, algorithm)


def load_key(path) -> "object":
    """Read a key from the JSON that `PqcKeyPair.to_json` writes."""
    from ube_foundation import PqcKeyPair

    return PqcKeyPair.from_json(Path(path).read_text(encoding="utf-8"))


def key_id_of(key) -> str:
    return signer_for(key).key_id()


def build(
    *,
    action: dict,
    decision: str,
    observed_status: dict,
    signing_key,
    receipt_id: str | None = None,
    issued_at: str | None = None,
    algorithm: str | None = None,
    diagnostics: dict | None = None,
) -> dict:
    return nti_receipt.build_v4(
        action=action,
        decision=decision,
        observed_status=observed_status,
        signing_key=signing_key,
        receipt_id=receipt_id,
        issued_at=issued_at,
        algorithm=algorithm,
        diagnostics=diagnostics,
    )


def action(
    *,
    actor: str,
    capability_id: str,
    capability_token_ref: str,
    effect: Any,
    signer_id: str,
) -> dict:
    """The five fields a /4 receipt requires, with the effect digest derived once."""
    return {
        "actor": actor,
        "capability_id": capability_id,
        "capability_token_ref": capability_token_ref,
        "payload_hash": digest_of_effect(effect),
        "signer_id": signer_id,
    }


def observed_status(
    *,
    reported_mode: str,
    reason_code: str,
    source_id: str,
    response: Any,
    recorded_at: str,
    revoked_at: str | None = None,
) -> dict:
    return {
        "reported_mode": reported_mode,
        "reason_code": reason_code,
        "source_id": source_id,
        "response_digest": digest_of_effect(response),
        "revoked_at": revoked_at,
        "recorded_at": recorded_at,
    }


def issuer_of(receipt: dict) -> str | None:
    """The operator a receipt says signed it.

    The WIMSE projection puts it at the top level where the actor cannot reach
    it; the base /4 shape keeps it beside the actor. Both are read, and neither
    is trusted until the trust store agrees.
    """
    if receipt.get("signer_id"):
        return receipt["signer_id"]
    action_block = receipt.get("action")
    if isinstance(action_block, dict):
        return action_block.get("signer_id")
    return None
