"""Shared plumbing for the agent-to-agent delegation demonstration.

Three principals, three roles, no shared secret:

    agent:planner@org:alpha     decides what should happen and delegates
    org:alpha:ops-approver      a person who authorises this exact step
    agent:executor@org:alpha    performs it and signs the receipt

The person is Ed25519 because the action-authorisation rule in this repository
(ADR 0049, ported in `nti_domain.authorization`) signs with Ed25519. The agents
are ML-DSA-87 because receipts are. Two algorithms, two documents, two checks:
an authorisation is not a receipt and must not be verified as one.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "packages" / "nti-three-domain"))

from nti_domain import authorization, receipts  # noqa: E402

RUN = HERE / "run"
KEYS = RUN / "keys"
REQUESTS = RUN / "delegations"
EVIDENCE = RUN / "evidence"
REPORTS = RUN / "reports"
POLICY = RUN / "policy"

PLANNER = "agent:planner@org:alpha"
EXECUTOR = "agent:executor@org:alpha"
HELPER = "agent:helper@org:alpha"
APPROVER = "org:alpha:ops-approver"
ORG = "org:alpha"
CONTRACT = "contract:supply"
OPERATION = "fulfil"
EFFECT = {"order_id": "ORD-1041", "units": 2400, "destination": "NL-AMS-01"}

# Fixed instants, so two runs of the demonstration produce the same verdicts.
NOW_MS = 1766400000000          # 2026-12-22T08:00:00Z
ISSUED_MS = NOW_MS - 60_000
EXPIRES_MS = NOW_MS + 3_600_000


def ensure_dirs() -> None:
    for path in (KEYS, REQUESTS, EVIDENCE, REPORTS, POLICY):
        path.mkdir(parents=True, exist_ok=True)


def load_or_create_agent_key(name: str):
    from ube_foundation import PqcKeyPair

    ensure_dirs()
    path = KEYS / f"{name}.json"
    if path.exists():
        return PqcKeyPair.from_json(path.read_text(encoding="utf-8"))
    key = PqcKeyPair()
    path.write_text(key.to_json(), encoding="utf-8")
    os.chmod(path, 0o600)
    return key


def agent_key_name(actor: str) -> str:
    """One key file name per agent, derived the same way everywhere.

    `delegate.py` and `execute.py` disagreed about this for a while, which
    produced two keys for one agent and a receipt the verifier could not place.
    """
    return actor.split("@")[0].replace(":", "-")


def publish_public_key(name: str) -> Path:
    key = load_or_create_agent_key(name)
    path = KEYS / f"{name}.pub"
    path.write_text(key.public_key_hex() + "\n", encoding="utf-8")
    return path


def load_or_create_approver_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    ensure_dirs()
    path = KEYS / "ops-approver.json"
    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw["private_key"]))
    else:
        key = Ed25519PrivateKey.generate()
        path.write_text(
            json.dumps(
                {
                    "private_key": base64.b64encode(
                        key.private_bytes(
                            encoding=serialization.Encoding.Raw,
                            format=serialization.PrivateFormat.Raw,
                            encryption_algorithm=serialization.NoEncryption(),
                        )
                    ).decode("ascii")
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return key, public


def approver_signer(public: bytes) -> dict:
    return authorization.signer_entry(APPROVER, public)


def write_json(path: Path, document) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def planner_key():
    return load_or_create_agent_key("agent-planner")


def signers_for(key) -> dict:
    """key_id -> public key, the shape the delegation check expects."""
    return {receipts.key_id_of(key): key.public_key_hex()}


def sign_delegation(document: dict, *, key=None) -> dict:
    """Agent A signs what it is willing to have done."""
    from nti_domain import delegation as delegation_module

    return delegation_module.sign(document, key=key or planner_key())


def delegation_document(
    *,
    delegation_id: str,
    delegate: str,
    effect: dict = EFFECT,
    operation: str = OPERATION,
    contract_id: str = CONTRACT,
    max_units: int = 2400,
    issued_at_ms: int = ISSUED_MS,
    expires_at_ms: int = EXPIRES_MS,
    parent: str | None = None,
    delegator: str = PLANNER,
    authorization_id: str | None = None,
) -> dict:
    return {
        "schema": "nti.delegation/1",
        "delegation_id": delegation_id,
        "parent_delegation_id": parent,
        "delegator": delegator,
        "delegate": delegate,
        "scope": {
            "contract_id": contract_id,
            "operations": [operation],
            "max_units": max_units,
        },
        "expected_effect": effect,
        "expected_effect_digest": receipts.digest_of_effect(effect),
        "authorization_id": authorization_id,
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
    }


def execution_receipt(*, key, delegation: dict, effect: dict | None = None, actor: str = EXECUTOR,
                      receipt_id: str = "9a51c000-2000-4000-8000-000000000001",
                      issued_at: str = "2026-12-22T08:01:00Z") -> dict:
    """The receipt agent B signs after acting.

    The delegation identifier travels as the capability token reference, which is
    what lets a verifier tie this receipt to that delegation without a second
    lookup service.
    """
    effect = effect if effect is not None else delegation["expected_effect"]
    return receipts.build(
        action=receipts.action(
            actor=actor,
            capability_id=delegation["scope"]["contract_id"],
            capability_token_ref=delegation["delegation_id"],
            effect=effect,
            signer_id=ORG,
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant",
            reason_code="executed",
            source_id=f"receiver:{ORG}:executor-host",
            response={"operation": OPERATION, "completed": True},
            recorded_at=issued_at,
        ),
        signing_key=key,
        receipt_id=receipt_id,
        issued_at=issued_at,
        diagnostics={
            "delegation_id": delegation["delegation_id"],
            "parent_delegation_id": delegation.get("parent_delegation_id"),
            "authorization_id": delegation.get("authorization_id"),
            "note": "the executor's own account of the run; the receipt signs it, it does not confirm it",
        },
    )
