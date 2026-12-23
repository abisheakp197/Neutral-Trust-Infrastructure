"""Shared plumbing for the two-organization demonstration.

Organization A and Organization B are separate scripts with separate state. This
module holds only what both need to agree on: where files go, how a key is
created and persisted, and how a bundle is assembled. It deliberately holds no
verification logic, because that is the thing B must not inherit from A.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "packages" / "nti-three-domain"))

from nti_domain import receipts, transport  # noqa: E402

RUN = HERE / "run"
KEYS = RUN / "keys"
BUNDLES = RUN / "bundles"
REPORTS = RUN / "reports"
TRUST = RUN / "trust"
STATE = RUN / "state"

ORG_A = "org:alpha"
ORG_B = "org:beta"
ACTOR = "agent:fulfilment@org:alpha"
CONTRACT = "contract:order-fulfilment"
TOKEN = "del-9f21"
ORDER = {"order_id": "ORD-1041", "units": 2400, "currency": "USD", "destination": "NL-AMS-01"}


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ensure_dirs() -> None:
    for path in (KEYS, BUNDLES, REPORTS, TRUST, STATE):
        path.mkdir(parents=True, exist_ok=True)


def key_path(name: str) -> Path:
    return KEYS / f"{name}.json"


def load_or_create_key(name: str):
    """A persisted key pair, so a re-run does not change every receipt.

    The private half lives in run/keys and is never committed: .gitignore covers
    run/. A demonstration that regenerated its key each run would produce
    receipts nobody could compare between runs, which is worse for review.
    """
    from ube_foundation import PqcKeyPair

    ensure_dirs()
    path = key_path(name)
    if path.exists():
        return PqcKeyPair.from_json(path.read_text(encoding="utf-8"))
    key = PqcKeyPair()
    path.write_text(key.to_json(), encoding="utf-8")
    os.chmod(path, 0o600)
    return key


def public_key_file(name: str) -> Path:
    """The public half, as hex text: what travels out of band to the other party."""
    key = load_or_create_key(name)
    path = KEYS / f"{name}.pub"
    path.write_text(key.public_key_hex() + "\n", encoding="utf-8")
    return path


def write_json(path: Path, document) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def trust_store_for_b(issuer_entries: list[dict], policy_id: str = "org-beta:accepted-issuers:2026-12") -> dict:
    """Organization B's policy. Built by B, from keys it was given out of band."""
    return {
        "schema": "nti.trust.issuers/1",
        "policy_id": policy_id,
        "issuers": [{"issuer_id": ORG_A, "keys": issuer_entries}],
    }


def key_entry(key, status: str = "active", revoked_at=None, not_before=None, not_after=None,
              superseded_by=None) -> dict:
    return {
        "key_id": receipts.key_id_of(key),
        "public_key": key.public_key_hex(),
        "not_before": not_before,
        "not_after": not_after,
        "status": status,
        "revoked_at": revoked_at,
        "superseded_by": superseded_by,
    }


def build_receipt(*, key, receipt_id: str, issued_at: str | None = None, effect: dict | None = None,
                  decision: str = "Allow", reason_code: str = "executed",
                  source_id: str = "receiver:org-alpha:fulfilment-host",
                  recorded_at: str | None = None, response: dict | None = None,
                  omit_status_provenance: bool = False):
    """The operation A performed, as a signed receipt.

    The effect is the order it acted on; the response is what its own host
    reported. Both are A's account of what happened, and the receipt says so.
    """
    issued_at = issued_at or now()
    recorded_at = recorded_at or issued_at
    effect = effect if effect is not None else ORDER
    response = response if response is not None else {"accepted": True, "units": ORDER["units"]}
    status = receipts.observed_status(
        reported_mode="policy_constant",
        reason_code=reason_code,
        source_id="" if omit_status_provenance else source_id,
        response=response,
        recorded_at=recorded_at,
    )
    return receipts.build(
        action=receipts.action(
            actor=ACTOR,
            capability_id=CONTRACT,
            capability_token_ref=TOKEN,
            effect=effect,
            signer_id=ORG_A,
        ),
        decision=decision,
        observed_status=status,
        signing_key=key,
        receipt_id=receipt_id,
        issued_at=issued_at,
    )


def bundle_for(receipt: dict, *, attachments: dict | None = None, created_at: str | None = None):
    return transport.Bundle(
        domain="org-to-org",
        receipt=receipt,
        attachments=attachments if attachments is not None else {
            "observation": {
                "source": "receiver:org-alpha:fulfilment-host",
                "kind": "provider_observation",
                "note": "the producer's own host log; not an independent measurement",
            }
        },
        created_at=created_at or now(),
        producer=ORG_A,
    )
