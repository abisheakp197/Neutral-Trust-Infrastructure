"""Generate the nti.wimse.interop/2 receipts, including the failing shapes.

Revision 2 of the WIMSE projection binds two things revision 1 left loose:

  signing_key_id      a top-level identifier, committed by Merkle slot 5, so the
                      name of the signing key cannot be re-pointed after signing
  source_version      inside receiver_observation, alongside the status digest,
                      source and read time, so a status answer names what
                      answered and at which version

Every receipt here is signed with one ML-DSA-87 key whose public half is
published beside it. The four signed cases differ only in what the issuer put in
the observation, so a verifier that answers differently is answering about the
observation and not about the signature. The two tampered cases are the clean
receipt with one field changed and the signature left alone, which is what an
attacker can actually do.

Run from the repository root:

    python interop/wimse-v2/generate.py
"""

from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

PROFILE = "nti.wimse.interop/2"
SCHEMA = "nti.receipt.pq/4"
OPERATOR = "org:example-lab"
ACTOR = f"agent:browser-01@{OPERATOR}"
CAPABILITY = "contract:expense-approval"
TOKEN = "del-7f3a91"
LOG = "log:receiver:tool-host:example-lab:2026-12-15"
SOURCE = "receiver:tool-host:example-lab"
SOURCE_VERSION = "wimse-receiver/2.1.0"
RECEIPT_ID = "5f2c1a10-0002-4000-8000-000000000001"
ISSUED_AT = "2026-12-15T10:00:01Z"

STATUS_RESPONSE = {"status": "active", "attempt": "attempt-0001"}
STATUS_DIGEST = nti_receipt.sha256_hex(nti_receipt.canonical_bytes(STATUS_RESPONSE))
PAYLOAD_HASH = nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"amount": 2400, "currency": "USD"}))


def observation(**overrides) -> dict:
    """The receiver's observation, complete unless a case removes something."""
    base = {
        "arrivals": 1,
        "attempt_id": "attempt-0001",
        "log_id": LOG,
        "observation_id": "obs-0001",
        "observed_through": "2026-12-15T10:00:00Z",
        "reason_code": "executed",
        "receipt_id": RECEIPT_ID,
        "recorded_at": "2026-12-15T10:00:00Z",
        "response_digest": STATUS_DIGEST,
        "revoked_at": None,
        "source_id": SOURCE,
        "source_version": SOURCE_VERSION,
        "submission_sealed": True,
    }
    for key in overrides.pop("omit", ()):
        base.pop(key, None)
    base.update(overrides)
    return base


def leaves(action: dict, decision: str, observation: dict, receipt_id: str, issued_at: str, signing_key_id: str) -> list[str]:
    """Revision 2: five slots, the fifth committing the signing key identifier."""
    return [
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(action)),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"decision": decision})),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(observation)),
        nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"receipt_id": receipt_id, "issued_at": issued_at})
        ),
        nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"signing_key_id": signing_key_id})
        ),
    ]


def build(key, signer, *, obs: dict, issued_at: str = ISSUED_AT) -> dict:
    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY,
        "capability_token_ref": TOKEN,
        "payload_hash": PAYLOAD_HASH,
    }
    key_id = signer.key_id()
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": RECEIPT_ID,
        "issued_at": issued_at,
        "action": action,
        "decision": "Allow",
        "receiver_observation": obs,
        "merkle_root": nti_receipt.merkle_root(
            leaves(action, "Allow", obs, RECEIPT_ID, issued_at, key_id)
        ),
        "signer_id": OPERATOR,
        "signing_key_id": key_id,
    }
    body["signature"] = {
        "alg": signer.algorithm,
        "value": signer.sign(nti_receipt.canonical_bytes(body)),
    }
    return body


def main() -> int:
    (HERE / "receipts").mkdir(exist_ok=True)
    (HERE / "keys").mkdir(exist_ok=True)

    key = PqcKeyPair()
    signer = nti_algorithms.signer(key)
    (HERE / "keys" / "WIMSE-V2-EX-01.pub").write_text(key.public_key_hex() + "\n")

    clean = build(key, signer, obs=observation())
    stale = build(
        key,
        signer,
        obs=observation(
            recorded_at="2026-12-15T09:00:00Z",
            observed_through="2026-12-15T09:00:00Z",
        ),
    )
    no_version = build(key, signer, obs=observation(omit=("source_version",)))
    no_digest = build(key, signer, obs=observation(omit=("response_digest",)))

    swapped_key = json.loads(json.dumps(clean))
    swapped_key["signing_key_id"] = "sha256:" + "0" * 64
    swapped_capability = json.loads(json.dumps(clean))
    swapped_capability["action"]["capability_token_ref"] = "del-000000"

    cases = {
        "receipt-v2-clean": clean,
        "receipt-v2-stale-status": stale,
        "receipt-v2-no-source-version": no_version,
        "receipt-v2-no-response-digest": no_digest,
        "receipt-v2-swapped-key-id": swapped_key,
        "receipt-v2-swapped-capability": swapped_capability,
    }
    for name, receipt in cases.items():
        path = HERE / "receipts" / f"{name}.json"
        path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")

    expected = {
        "receipt-v2-clean": {
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "why": "every required member present, status read two seconds before issue",
        },
        "receipt-v2-stale-status": {
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "why": "signed and intact, but the status read is an hour old",
        },
        "receipt-v2-no-source-version": {
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "why": "signed and intact, but the status answer does not say which version answered",
        },
        "receipt-v2-no-response-digest": {
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "why": "signed and intact, but no digest of the status response to check",
        },
        "receipt-v2-swapped-key-id": {
            "integrity_verdict": "FAIL",
            "authority_verdict": "NOT EVALUATED",
            "final_verdict": "FAIL",
            "exit": 1,
            "why": (
                "signing_key_id is slot 5, so renaming the key breaks the root and the signature. "
                "The status questions were never put, so the authority layer reports NOT EVALUATED "
                "rather than PASS"
            ),
        },
        "receipt-v2-swapped-capability": {
            "integrity_verdict": "FAIL",
            "authority_verdict": "NOT EVALUATED",
            "final_verdict": "FAIL",
            "exit": 1,
            "why": (
                "capability_token_ref is inside action, slot 1, so re-pointing it breaks the root. "
                "The status questions were never put, so the authority layer reports NOT EVALUATED "
                "rather than PASS"
            ),
        },
    }
    (HERE / "cases.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")

    for name, receipt in cases.items():
        print(f"{name:<32} root={receipt['merkle_root']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
