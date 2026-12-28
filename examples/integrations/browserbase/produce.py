#!/usr/bin/env python3
"""Producer: sign a synthetic delegation, bind evidence, write an export bundle.

    python produce.py --out run/producer

What it writes (all under --out):

    recipient-visible export: bundle.json (nti.evidence.bundle/1), receipt.json,
        evidence.json, identity.json, delegation.json, authorization.json
    published-keys/: receipt-signer.pub, delegator.pub, approver.pub
    keys/: local demonstration private keys, mode 0600 (never exported)
    meta.json: synthetic labels and identifiers

The receipt is produced by adapter.build_receipt, which calls the existing
`nti_domain.receipts.build` (nti_receipt.build_v4, ML-DSA-87). The evidence is
synthetic and says so. Browserbase was not contacted.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from nti_conformance.canonical import key_id

import nti_adapter as adapter
import common
import synthetic_producer
from nti_domain import authorization, delegation, transport


def produce_case(
    case_dir: Path,
    *,
    case_name: str = "valid",
    actor: str = synthetic_producer.AGENT_ACTOR,
    operator: str = synthetic_producer.ORG,
    delegation_id: str = synthetic_producer.DELEGATION_ID,
    effect: dict | None = None,
    receipt_id: str = synthetic_producer.RECEIPT_ID,
    evidence: dict | None = None,
    issued_at: str = synthetic_producer.ISSUED_AT,
    recorded_at: str = synthetic_producer.RECORDED_AT,
    issued_at_ms: int = synthetic_producer.ISSUED_MS,
    expires_at_ms: int = synthetic_producer.EXPIRES_MS,
) -> dict:
    case_dir = Path(case_dir)
    effect = dict(synthetic_producer.TASK_EFFECT if effect is None else effect)
    evidence = synthetic_producer.evidence_document() if evidence is None else dict(evidence)

    keys_dir = case_dir / "keys"
    published = case_dir / "published-keys"
    published.mkdir(parents=True, exist_ok=True)

    planner_key = common.load_or_create_pqc_keys(keys_dir / "agent-planner.json")
    runner_key = common.load_or_create_pqc_keys(keys_dir / f"{common.agent_key_name(actor)}.json")
    approver_key, approver_public = common.load_or_create_approver_key(keys_dir / "approver.json")

    approver_auth = authorization.sign_authorization(
        principal=actor,
        contract_id=synthetic_producer.CAPABILITY_ID,
        arguments=effect,
        signer_name=synthetic_producer.APPROVER,
        signer_key=approver_key,
        signer_public=approver_public,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        reason="synthetic-task-approval",
    )
    delegation_body = synthetic_producer.delegation_document(
        delegation_id=delegation_id,
        delegate=actor,
        effect=effect,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        authorization_id=approver_auth["id"],
    )
    signed_delegation = delegation.sign(delegation_body, key=planner_key)

    identity = synthetic_producer.identity_document(actor=actor, operator=operator)
    receipt = adapter.build_receipt(
        evidence=evidence,
        identity=identity,
        delegation=signed_delegation,
        signing_key=runner_key,
        receipt_id=receipt_id,
        issued_at=issued_at,
        recorded_at=recorded_at,
    )

    bundle = transport.Bundle(
        domain="agent-to-agent",
        receipt=receipt,
        attachments={
            "delegation": signed_delegation,
            "authorizations": [approver_auth],
            "observation": evidence,
        },
        created_at=issued_at,
        producer=operator,
    )
    bundle.write(case_dir / "bundle.json")

    common.write_json(case_dir / "receipt.json", receipt)
    common.write_json(case_dir / "evidence.json", evidence)
    common.write_json(case_dir / "identity.json", identity)
    common.write_json(case_dir / "delegation.json", signed_delegation)
    common.write_json(case_dir / "authorization.json", approver_auth)

    (published / "receipt-signer.pub").write_text(runner_key.public_key_hex() + "\n", encoding="utf-8")
    (published / "delegator.pub").write_text(planner_key.public_key_hex() + "\n", encoding="utf-8")
    (published / "approver.pub").write_text(approver_public.hex() + "\n", encoding="utf-8")

    receipt_key_id = key_id(bytes.fromhex(runner_key.public_key_hex()))
    delegator_key_id = key_id(bytes.fromhex(planner_key.public_key_hex()))
    meta = {
        "case": case_name,
        "synthetic": True,
        "data_origin": "synthetic",
        "provider": "none",
        "note": synthetic_producer.SYNTHETIC_STATEMENT,
        "actor": actor,
        "operator": operator,
        "delegation_id": delegation_id,
        "receipt_id": receipt_id,
        "evidence_id": evidence["evidence_id"],
        "session_id": evidence["session"]["session_id"],
        "receipt_signer_key_id": receipt_key_id,
        "delegator_key_id": delegator_key_id,
        "approver_id": synthetic_producer.APPROVER,
        "bundle": "bundle.json",
        "bundle_id": bundle.bundle_id,
        "receipt": receipt["receipt_id"],
        "published_keys": sorted(path.name for path in published.iterdir()),
    }
    common.write_json(case_dir / "meta.json", meta)
    return {
        "case_dir": case_dir,
        "bundle_path": case_dir / "bundle.json",
        "published_keys": published,
        "keys_dir": keys_dir,
        "meta": meta,
        "receipt": receipt,
        "evidence": evidence,
        "delegation": signed_delegation,
        "authorization": approver_auth,
        "planner_key": planner_key,
        "runner_key": runner_key,
        "approver_key": approver_key,
        "approver_public": approver_public,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(common.HERE / "run" / "producer"))
    args = parser.parse_args(argv)

    result = produce_case(Path(args.out))
    evidence = result["evidence"]
    receipt = result["receipt"]
    meta = result["meta"]
    print("synthetic browser evidence produced")
    print(f"  out           : {args.out}")
    print(f"  data origin   : {evidence['provenance']['data_origin']} (not Browserbase output)")
    print(f"  session id    : {evidence['session']['session_id']} (synthetic)")
    print(f"  events        : {len(evidence['events'])} (all marked synthetic)")
    print(f"  content digest: {evidence['digests']['content_sha256']}")
    print(f"  evidence digest: {receipt['observed_status']['response_digest']}")
    print(f"  receipt       : {receipt['schema']} {receipt['receipt_id']} ({receipt['signature']['alg']})")
    print(f"  bundle        : {result['bundle_path']} ({meta['bundle_id']})")
    print(f"  published keys: {result['published_keys']}")
    print("  next          : make_receiver_policy.py --published-keys "
          f"{result['published_keys']} --out {Path(args.out).parent / 'receiver' / 'policy.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
