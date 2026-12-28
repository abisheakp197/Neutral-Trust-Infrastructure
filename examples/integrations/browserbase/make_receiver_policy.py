#!/usr/bin/env python3
"""Receiver-side setup: write this receiver's own policy and trust material.

    python make_receiver_policy.py \
        --published-keys run/producer/published-keys \
        --out run/receiver/policy.json

This script belongs to the receiver side. It defines the identity, task effect,
capability and trust anchors the receiver expects, and reads only the producer's
published public keys (the out-of-band key exchange in this single-machine
demonstration). It never reads the producer's private keys or database.

`receiver.py` consumes the policy file this script writes. The two files are
deliberately separate so the receiver's expectations do not come from the
producer's evidence.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from nti_conformance.canonical import key_id

from nti_domain import authorization

HERE = Path(__file__).resolve().parent
POLICY_SCHEMA = "nti.browserbase.receiver-policy/1"

# The receiver's own expectations. They intentionally do not import the
# producer's constants: a receiver that takes its expectation from the producer
# checks nothing.
EXPECTED_OPERATOR = "org:nti-reference-harness"
EXPECTED_ACTOR = "agent:browser-runner@org:nti-reference-harness"
EXPECTED_CAPABILITY_ID = "browser:observe"
EXPECTED_OPERATION = "observe_page"
EXPECTED_EFFECT = {
    "task_id": "task-synthetic-0001",
    "operation": "observe_page",
    "url": "https://example.test/synthetic-portal",
    "units": 1,
    "max_pages": 1,
}
EXPECTED_APPROVER = "org:nti-reference-harness:task-approver"


def read_hex(path: Path) -> str:
    if not path.is_file():
        raise SystemExit(f"published key {path} is missing")
    return path.read_text(encoding="utf-8").strip()


def build_policy(
    published_keys: Path,
    *,
    policy_id: str = "receiver:synthetic-browser-evaluation:2026-12",
    revoked_authority_ids: list[str] | tuple[str, ...] = (),
) -> dict:
    published_keys = Path(published_keys)
    receipt_signer = read_hex(published_keys / "receipt-signer.pub")
    delegator = read_hex(published_keys / "delegator.pub")
    approver_public_hex = read_hex(published_keys / "approver.pub")
    approver_public = bytes.fromhex(approver_public_hex)

    return {
        "schema": POLICY_SCHEMA,
        "policy_id": policy_id,
        "note": "Receiver-owned expectations and trust anchors for the synthetic Browserbase example.",
        "trust_store": {
            "schema": "nti.trust.issuers/1",
            "policy_id": f"{policy_id}:trust",
            "issuers": [
                {
                    "issuer_id": EXPECTED_OPERATOR,
                    "keys": [
                        {
                            "key_id": key_id(bytes.fromhex(receipt_signer)),
                            "public_key": receipt_signer,
                            "status": "active",
                        }
                    ],
                }
            ],
        },
        "delegation_signers": {
            key_id(bytes.fromhex(delegator)): delegator,
        },
        "authorization_signers": [
            authorization.signer_entry(EXPECTED_APPROVER, approver_public),
        ],
        "expected_identity": {
            "actor": EXPECTED_ACTOR,
            "operator": EXPECTED_OPERATOR,
        },
        "expected_capability_id": EXPECTED_CAPABILITY_ID,
        "expected_operation": EXPECTED_OPERATION,
        "expected_effect": dict(EXPECTED_EFFECT),
        "required_attachments": ["observation", "delegation", "authorizations"],
        "require_provenance": True,
        "synthetic_allowed": True,
        "replay_policy": "reject",
        "revoked_authority_ids": sorted(set(revoked_authority_ids)),
    }


def write_policy(path: Path, policy: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--published-keys", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--policy-id", default="receiver:synthetic-browser-evaluation:2026-12")
    parser.add_argument(
        "--revoke-id",
        action="append",
        default=[],
        help="delegation or authorisation id this receiver treats as revoked",
    )
    args = parser.parse_args(argv)

    policy = build_policy(
        Path(args.published_keys),
        policy_id=args.policy_id,
        revoked_authority_ids=args.revoke_id,
    )
    target = write_policy(Path(args.out), policy)
    print(f"receiver policy written: {target}")
    print(f"  policy id     : {policy['policy_id']}")
    print(f"  expected actor: {policy['expected_identity']['actor']}")
    print(f"  expected eff. : {policy['expected_capability_id']} / {policy['expected_operation']}")
    print(f"  revoked ids   : {policy['revoked_authority_ids'] or '[]'}")
    print("  trust anchors : receiver-pinned public keys (received out of band)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
