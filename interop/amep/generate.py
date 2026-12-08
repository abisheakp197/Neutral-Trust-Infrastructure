"""Generate the four interoperability receipts AMEP asked for, as nti.receipt.pq/4.

Each receipt is produced by the same builder the gate uses
(integrations/agentic-datacenter/nti_receipt.py) and signed with a fresh
ML-DSA-87 key whose public half is published beside it.

The four cases differ only in what the engine established about the status of
the grant, and in who operated the sidecar that signed:

  receipt-revoked          check attempted, grant found Revoked
  receipt-unknown          check attempted, nothing to consult, status Unknown
  receipt-never-attempted  check never attempted
  receipt-same-operator    sound step, signed by a sidecar under the agent's operator

Run from the repository root:

    python interop/amep/generate.py
"""

from __future__ import annotations

import json
import pathlib
import sys
import uuid

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

OPERATOR = "org:example-lab"
ASSESSOR = "org:external-assessor"
AGENT = "agent:browser-01"
CONTRACT = "contract:expense-approval"
TOKEN = "del-7f3a91"
NAMESPACE = uuid.UUID("6f1d3c2a-5b7e-4f8a-9c1d-000000000001")

# The status response a source would have returned, digested the way a receipt
# records it: sha256 over canonical JSON, not over prose.
STATUS_RESPONSE = {
    "revoked": {"status": "revoked"},
    "active": {"status": "active"},
}


def response_digest(key: str | None) -> str | None:
    if key is None:
        return None
    return nti_receipt.sha256_hex(nti_receipt.canonical_bytes(STATUS_RESPONSE[key]))


def observed(reported_mode: str, reason_code: str, source_id: str | None, response: str | None, revoked_at, recorded_at: str) -> dict:
    return {
        "reported_mode": reported_mode,
        "reason_code": reason_code,
        "source_id": source_id,
        "response_digest": response_digest(response),
        "revoked_at": revoked_at,
        "recorded_at": recorded_at,
    }


def build_case(
    *,
    name: str,
    decision: str,
    status: dict,
    signer_operator: str,
    issued_at: str,
) -> dict:
    action = {
        "actor": f"{AGENT}@{OPERATOR}",
        # Inside the signature since schema /4 revision 2: the operator that ran
        # the signer, so the same-operator question is answerable from the
        # receipt rather than from a manifest beside it.
        "signer_id": signer_operator,
        "capability_id": CONTRACT,
        "capability_token_ref": TOKEN,
        "payload_hash": nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"amount": 2400, "currency": "USD", "vendor": "acme"})
        ),
    }

    key = PqcKeyPair()
    receipt = nti_receipt.build_v4(
        action=action,
        decision=decision,
        observed_status=status,
        signing_key=key,
        receipt_id=str(uuid.uuid5(NAMESPACE, f"amep-interop-{name}")),
        issued_at=issued_at,
    )

    (HERE / "receipts").mkdir(exist_ok=True)
    (HERE / "keys").mkdir(exist_ok=True)
    (HERE / "receipts" / f"{name}.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    (HERE / "keys" / f"{name}.pub").write_text(key.public_key_hex() + "\n")

    return {
        "receipt": f"{name}.json",
        "key": f"{name}.pub",
        "receipt_id": receipt["receipt_id"],
        "issued_at": receipt["issued_at"],
        "signing_key_id": receipt["signing_key_id"],
        "decision": receipt["decision"],
        "signer_id": receipt["action"]["signer_id"],
        "actor_operator": OPERATOR,
        "same_operator_as_actor": signer_operator == OPERATOR,
        "observed_status": {
            "reported_mode": status["reported_mode"],
            "reason_code": status["reason_code"],
            "source_id": status["source_id"],
        },
    }


def main() -> int:
    cases = [
        build_case(
            name="receipt-revoked",
            decision="Deny",
            status=observed(
                "policy_constant",
                "revoked",
                "policy:nti-interop",
                "revoked",
                "2026-12-07T08:55:00Z",
                "2026-12-07T09:00:00Z",
            ),
            signer_operator=ASSESSOR,
            issued_at="2026-12-07T09:00:02Z",
        ),
        build_case(
            name="receipt-unknown",
            decision="Deny",
            status=observed("none", "unknown", None, None, None, "2026-12-07T09:05:00Z"),
            signer_operator=ASSESSOR,
            issued_at="2026-12-07T09:05:02Z",
        ),
        build_case(
            name="receipt-never-attempted",
            decision="Deny",
            status=observed("not_attempted", "not_attempted", None, None, None, "2026-12-07T09:10:00Z"),
            signer_operator=ASSESSOR,
            issued_at="2026-12-07T09:10:02Z",
        ),
        build_case(
            name="receipt-same-operator",
            decision="Allow",
            status=observed(
                "policy_constant",
                "active",
                "policy:nti-interop",
                "active",
                None,
                "2026-12-07T09:15:00Z",
            ),
            signer_operator=OPERATOR,
            issued_at="2026-12-07T09:15:02Z",
        ),
    ]

    manifest = {
        "case_set": "amep-interop-2026-12",
        "specification": nti_receipt.SCHEMA_V4,
        "generated_by": "interop/amep/generate.py",
        "note": (
            "decision is the enforcement outcome (Allow/Deny). Whether the evidence holds up is "
            "the verifier's finding (evidence_verdict: PASS/FAIL/INCONCLUSIVE), and is deliberately "
            "not part of what the issuer signs. action.signer_id is inside the signature, so the "
            "same-operator case is checkable from the receipt alone: compare it with the operator "
            "in action.actor."
        ),
        "cases": cases,
    }
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    for case in cases:
        print(
            f'{case["receipt"]:32s} {case["decision"]:5s} '
            f'signer={case["signer_id"]:24s} mode={case["observed_status"]["reported_mode"]}'
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
