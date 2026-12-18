"""Generate the nti.wimse.interop/3 receipts, the policy files and the states.

Revision 3 adds a neutral anchor: the redemption is a leaf in a transparency
log, the log publishes a signed checkpoint over the head, and the receipt carries
an inclusion proof from the leaf to that head. Two inputs are policy
(`policy/trust-store*.json`) and one is observation (`state/state-*.json`); the
state is what lets a verifier notice that a log gave two answers, or that one
single-use token was redeemed twice.

The tree code here is written independently of the verifier's. Both follow the
same rule (ordered leaves, odd node promoted unchanged), and the clean case only
passes if the two implementations agree, which is the point of pinning it.

Run from the repository root:

    python interop/wimse-v3/generate.py
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

PROFILE = "nti.wimse.interop/3"
SCHEMA = "nti.receipt.pq/4"
LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"

OPERATOR = "org:example-lab"
ACTOR = f"agent:browser-01@{OPERATOR}"
CAPABILITY = "contract:expense-approval"
TOKEN = "del-7f3a91"
JTI = TOKEN
ATTEMPT = "attempt-0001"
RECEIPT_ID = "5f2c1a10-0003-4000-8000-000000000001"
ISSUED_AT = "2026-12-15T10:00:01Z"

LOG_A = "log:transparency:example-a"
LOG_B = "log:transparency:example-b"
POLICY = "policy:accepted-logs:2026-12"
BEACON_ROUND = 1234567
GLOBAL_SEQUENCE = 88123

SOURCE = "receiver:tool-host:example-a"
SOURCE_VERSION = "wimse-receiver/2.1.0"
STATUS_RESPONSE = {"status": "active", "attempt": ATTEMPT}
STATUS_DIGEST = nti_receipt.sha256_hex(nti_receipt.canonical_bytes(STATUS_RESPONSE))
PAYLOAD_HASH = nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"amount": 2400, "currency": "USD"}))

# Three redemptions that were already in the log, then ours at index 3.
EARLIER = [
    {
        "attempt_id": "attempt-0091",
        "jti": "del-0000a1",
        "receipt_id": "5f2c1a10-0003-4000-8000-0000000000a1",
        "global_sequence": 88120,
    },
    {
        "attempt_id": "attempt-0092",
        "jti": "del-0000a2",
        "receipt_id": "5f2c1a10-0003-4000-8000-0000000000a2",
        "global_sequence": 88121,
    },
    {
        "attempt_id": "attempt-0093",
        "jti": "del-0000a3",
        "receipt_id": "5f2c1a10-0003-4000-8000-0000000000a3",
        "global_sequence": 88122,
    },
]
OUR_LEAF = {
    "attempt_id": ATTEMPT,
    "jti": JTI,
    "receipt_id": RECEIPT_ID,
    "global_sequence": GLOBAL_SEQUENCE,
}


def leaf_hash(leaf_hex: str) -> bytes:
    return hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(leaf_hex)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX.encode() + left + right).digest()


def levels(leaves: list[str]) -> list[list[bytes]]:
    level = [leaf_hash(item) for item in leaves]
    out = [level]
    while len(level) > 1:
        nxt = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        out.append(nxt)
        level = nxt
    return out


def audit_path(leaves: list[str], index: int) -> list[str]:
    out: list[str] = []
    i = index
    for level in levels(leaves)[:-1]:
        if i % 2 == 1:
            out.append(level[i - 1].hex())
        elif i + 1 < len(level):
            out.append(level[i + 1].hex())
        i //= 2
    return out


def observation(**overrides) -> dict:
    base = {
        "arrivals": 1,
        "attempt_id": ATTEMPT,
        "log_id": "log:receiver:tool-host:example-a:2026-12-15",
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


def statement(anchor: dict) -> bytes:
    return nti_receipt.canonical_bytes(
        {
            "log_id": anchor["log_id"],
            "tree_size": anchor["tree_size"],
            "tree_head": anchor["tree_head"],
            "beacon_round": anchor["beacon_round"],
        }
    )


def anchor_for(ckpt_signer, *, log_id: str = LOG_A, path_index: int = 3) -> dict:
    leaves = [nti_receipt.sha256_hex(nti_receipt.canonical_bytes(item)) for item in EARLIER]
    leaves.append(nti_receipt.sha256_hex(nti_receipt.canonical_bytes(OUR_LEAF)))
    anchor = {
        "log_id": log_id,
        "policy_id": POLICY,
        "tree_size": len(leaves),
        "tree_head": levels(leaves)[-1][0].hex(),
        "leaf": dict(OUR_LEAF),
        "leaf_index": 3,
        "inclusion_path": audit_path(leaves, path_index),
        "beacon_round": BEACON_ROUND,
    }
    anchor["checkpoint_signature"] = {
        "alg": ckpt_signer.algorithm,
        "key_id": ckpt_signer.key_id(),
        "value": ckpt_signer.sign(statement(anchor)),
    }
    return anchor


def build(receipt_signer, *, anchor, obs: dict) -> dict:
    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY,
        "capability_token_ref": TOKEN,
        "payload_hash": PAYLOAD_HASH,
    }
    signing_key_id = receipt_signer.key_id()
    root = nti_receipt.merkle_root(
        [
            nti_receipt.sha256_hex(nti_receipt.canonical_bytes(action)),
            nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"decision": "Allow"})),
            nti_receipt.sha256_hex(nti_receipt.canonical_bytes(obs)),
            nti_receipt.sha256_hex(
                nti_receipt.canonical_bytes({"receipt_id": RECEIPT_ID, "issued_at": ISSUED_AT})
            ),
            nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"signing_key_id": signing_key_id})),
            nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"anchor": anchor})),
        ]
    )
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": RECEIPT_ID,
        "issued_at": ISSUED_AT,
        "action": action,
        "decision": "Allow",
        "receiver_observation": obs,
        "signer_id": OPERATOR,
        "signing_key_id": signing_key_id,
        "anchor": anchor,
        "merkle_root": root,
    }
    body["signature"] = {
        "alg": receipt_signer.algorithm,
        "value": receipt_signer.sign(nti_receipt.canonical_bytes(body)),
    }
    return body


def trust_store(ckpt_key, *, accepted_log: str = LOG_A) -> dict:
    signer = nti_algorithms.signer(ckpt_key)
    return {
        "schema": "nti.trust.accepted-logs/1",
        "policy_id": POLICY,
        "accepted": [
            {
                "log_id": accepted_log,
                "roles": ["transparency-log", "clearing-registry"],
                "checkpoint_keys": [
                    {"key_id": signer.key_id(), "public_key": ckpt_key.public_key_hex()}
                ],
                "status": "accepted",
                "valid_from": "2026-12-01T00:00:00Z",
                "valid_until": None,
            }
        ],
        "status_anchors": [
            {
                "source_id": SOURCE,
                "source_versions": [SOURCE_VERSION],
                "max_age_seconds": 300,
                "status": "accepted",
            }
        ],
    }


def main() -> int:
    for name in ("receipts", "keys", "policy", "state"):
        (HERE / name).mkdir(exist_ok=True)

    receipt_key = PqcKeyPair()
    receipt_signer = nti_algorithms.signer(receipt_key)
    ckpt_key = PqcKeyPair()
    rogue_key = PqcKeyPair()
    (HERE / "keys" / "WIMSE-V3-EX-01.pub").write_text(receipt_key.public_key_hex() + "\n")

    clean_anchor = anchor_for(nti_algorithms.signer(ckpt_key))
    bad_path_anchor = anchor_for(nti_algorithms.signer(ckpt_key), path_index=2)
    other_log_anchor = anchor_for(nti_algorithms.signer(ckpt_key), log_id=LOG_B)
    unpinned_anchor = anchor_for(nti_algorithms.signer(rogue_key))

    cases = {
        "receipt-v3-clean": build(receipt_signer, anchor=clean_anchor, obs=observation()),
        "receipt-v3-no-anchor": build(receipt_signer, anchor=None, obs=observation()),
        "receipt-v3-bad-inclusion": build(receipt_signer, anchor=bad_path_anchor, obs=observation()),
        "receipt-v3-other-log": build(receipt_signer, anchor=other_log_anchor, obs=observation()),
        "receipt-v3-unpinned-key": build(receipt_signer, anchor=unpinned_anchor, obs=observation()),
        "receipt-v3-no-source-version": build(
            receipt_signer, anchor=clean_anchor, obs=observation(omit=("source_version",))
        ),
    }
    swapped_key = json.loads(json.dumps(cases["receipt-v3-clean"]))
    swapped_key["signing_key_id"] = "sha256:" + "0" * 64
    swapped_capability = json.loads(json.dumps(cases["receipt-v3-clean"]))
    swapped_capability["action"]["capability_token_ref"] = "del-000000"
    cases["receipt-v3-swapped-key-id"] = swapped_key
    cases["receipt-v3-swapped-capability"] = swapped_capability

    for name, receipt in cases.items():
        (HERE / "receipts" / f"{name}.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        )

    (HERE / "policy" / "trust-store.json").write_text(
        json.dumps(trust_store(ckpt_key), indent=2, sort_keys=True) + "\n"
    )
    (HERE / "policy" / "trust-store-other-log.json").write_text(
        json.dumps(trust_store(ckpt_key, accepted_log=LOG_B), indent=2, sort_keys=True) + "\n"
    )

    empty_state = {"schema": "nti.anchor.state/1", "checkpoints": [], "redemptions": []}
    conflict = {
        "schema": "nti.anchor.state/1",
        "checkpoints": [
            {"log_id": LOG_A, "tree_size": 4, "tree_head": "ff" * 32, "beacon_round": BEACON_ROUND}
        ],
        "redemptions": [],
    }
    duplicate = {
        "schema": "nti.anchor.state/1",
        "checkpoints": [],
        "redemptions": [
            {
                "jti": JTI,
                "attempt_id": ATTEMPT,
                "receipt_id": "5f2c1a10-0003-4000-8000-0000000000ff",
                "log_id": LOG_A,
                "global_sequence": GLOBAL_SEQUENCE + 1,
                "beacon_round": BEACON_ROUND,
                "tree_head": clean_anchor["tree_head"],
            }
        ],
    }
    cross_silo = {
        "schema": "nti.anchor.state/1",
        "checkpoints": [],
        "redemptions": [
            {
                "jti": JTI,
                "attempt_id": ATTEMPT,
                "receipt_id": RECEIPT_ID,
                "log_id": LOG_B,
                "global_sequence": GLOBAL_SEQUENCE,
                "beacon_round": BEACON_ROUND,
                "tree_head": clean_anchor["tree_head"],
            }
        ],
    }
    for name, document in (
        ("state-empty", empty_state),
        ("state-conflict", conflict),
        ("state-duplicate", duplicate),
        ("state-cross-silo", cross_silo),
    ):
        (HERE / "state" / f"{name}.json").write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n"
        )

    print(f"receipt key    {receipt_signer.key_id()}")
    print(f"checkpoint key {nti_algorithms.signer(ckpt_key).key_id()}")
    print(f"tree head      {clean_anchor['tree_head']}")
    print(f"leaf index     {clean_anchor['leaf_index']} of {clean_anchor['tree_size']}")
    print(f"inclusion      {len(clean_anchor['inclusion_path'])} siblings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
