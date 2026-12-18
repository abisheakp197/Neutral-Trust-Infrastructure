"""Build NTI receipts for Njål Soll's six composed-chain vectors.

Each receipt is the NTI-side artifact for one of his scenarios: what the issuer
would sign if the chain behaved as his vector says it should, or (for b and c2)
what would be signed if the gate failed to stop it. Generation uses the same
primitives as interop/wimse-v2/generate.py; verdicts come from the published
nti-conformance 0.5.0 wheel, never from this script.
"""

from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, "/tmp/nti/integrations/agentic-datacenter")

import nti_algorithms
import nti_receipt
from ube_foundation import PqcKeyPair

OUT = pathlib.Path(__file__).resolve().parent
PROFILE = "nti.wimse.interop/2"
SCHEMA = "nti.receipt.pq/4"
SIGNER = "org:reht-receiver"
ACTOR = "agent:justtp-workload-1@org:reht"
CAPABILITY = "permit:permit-1"
TOKEN = "wag:session-1"
LOG = "log:receiver:justtp:reht:2026-12-18"
SOURCE = "receiver:justtp:reht"
SOURCE_VERSION = "justtp-receiver/0.3.0"
ISSUED_AT = "2026-12-18T13:10:01Z"

EFFECT = {"action": "pay", "amount": 10, "recipient": "a"}
MUTATED = {"action": "pay", "amount": 10000, "recipient": "a"}


def h(value: dict) -> str:
    return nti_receipt.sha256_hex(nti_receipt.canonical_bytes(value))


PAYLOAD_HASH = h(EFFECT)
MUTATED_PAYLOAD_HASH = h(MUTATED)
STATUS_RESPONSE = {"status": "active", "attempt": "attempt-0001"}
STATUS_DIGEST = h(STATUS_RESPONSE)


def observation(receipt_id: str, *, attempt: str = "attempt-0001", arrivals: int = 1,
                sealed: bool = True) -> dict:
    return {
        "arrivals": arrivals,
        "attempt_id": attempt,
        "log_id": LOG,
        "observation_id": "obs-" + attempt,
        "observed_through": "2026-12-18T13:10:00Z",
        "reason_code": "executed",
        "receipt_id": receipt_id,
        "recorded_at": "2026-12-18T13:10:00Z",
        "response_digest": STATUS_DIGEST,
        "revoked_at": None,
        "source_id": SOURCE,
        "source_version": SOURCE_VERSION,
        "submission_sealed": sealed,
    }


def leaves(action: dict, decision: str, obs: dict | None, receipt_id: str,
           issued_at: str, signing_key_id: str) -> list[str]:
    slots = [
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(action)),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"decision": decision})),
    ]
    if obs is not None:
        slots.append(nti_receipt.sha256_hex(nti_receipt.canonical_bytes(obs)))
    slots.append(
        nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"receipt_id": receipt_id, "issued_at": issued_at})
        )
    )
    slots.append(
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"signing_key_id": signing_key_id}))
    )
    return slots


def build(key, signer, *, name: str, payload_hash: str, obs: dict | None,
          include_observation: bool = True) -> dict:
    receipt_id = "5f2c1a10-0002-4000-8000-0000000000" + name[-2:]
    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY,
        "capability_token_ref": TOKEN,
        "payload_hash": payload_hash,
    }
    key_id = signer.key_id()
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": receipt_id,
        "issued_at": ISSUED_AT,
        "action": action,
        "decision": "Allow",
        "merkle_root": nti_receipt.merkle_root(
            leaves(action, "Allow", obs, receipt_id, ISSUED_AT, key_id)
        ),
        "signer_id": SIGNER,
        "signing_key_id": key_id,
    }
    if include_observation:
        body["receiver_observation"] = obs
    body["signature"] = {"alg": signer.algorithm,
                         "value": signer.sign(nti_receipt.canonical_bytes(body))}
    return body


def main() -> int:
    (OUT / "receipts").mkdir(exist_ok=True)
    (OUT / "keys").mkdir(exist_ok=True)
    key = PqcKeyPair()
    signer = nti_algorithms.signer(key)
    (OUT / "keys" / "NJAL-EX-01.pub").write_text(key.public_key_hex() + "\n")

    cases: dict[str, dict] = {}

    f = build(key, signer, name="f1", payload_hash=PAYLOAD_HASH,
              obs=observation("5f2c1a10-0002-4000-8000-0000000000f1"))
    cases["njal-f-valid"] = f

    # The replay never reaches the receipt layer; the receipt a replay would
    # produce is byte-identical to f. Kept as a copy so the run is explicit.
    cases["njal-a-replay-second"] = json.loads(json.dumps(f))

    # A receipt minted for a stolen bearer accepted under the wrong session key.
    # NTI has no presenter-proof field, so the receipt cannot carry the
    # difference; this is what the boundary looks like.
    cases["njal-b-stolen-bearer"] = build(
        key, signer, name="b1", payload_hash=PAYLOAD_HASH,
        obs=observation("5f2c1a10-0002-4000-8000-0000000000b1"))

    # c1: amount changed after signing, signature left alone
    c1 = json.loads(json.dumps(f))
    c1["action"]["payload_hash"] = MUTATED_PAYLOAD_HASH
    cases["njal-c1-mutated-after-signing"] = c1

    # c2: the gate signed the mutated effect. NTI is given no reference digest,
    # so this tests what it can see without one.
    cases["njal-c2-signed-over-mutation"] = build(
        key, signer, name="c2", payload_hash=MUTATED_PAYLOAD_HASH,
        obs=observation("5f2c1a10-0002-4000-8000-0000000000c2"))

    # c3: authorized retry, new attempt_id, same capability token
    cases["njal-c3-authorized-retry"] = build(
        key, signer, name="c3", payload_hash=PAYLOAD_HASH,
        obs=observation("5f2c1a10-0002-4000-8000-0000000000c3", attempt="attempt-0002"))

    # d: sealed submission, zero arrivals
    cases["njal-d-sealed-zero-arrivals"] = build(
        key, signer, name="d1", payload_hash=PAYLOAD_HASH,
        obs=observation("5f2c1a10-0002-4000-8000-0000000000d1", arrivals=0, sealed=True))

    # e: no receiver observation at all
    cases["njal-e-no-observation"] = build(
        key, signer, name="e1", payload_hash=PAYLOAD_HASH, obs=None,
        include_observation=False)

    for name, receipt in cases.items():
        (OUT / "receipts" / f"{name}.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        print(f"{name:<32} root={receipt['merkle_root'][:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
