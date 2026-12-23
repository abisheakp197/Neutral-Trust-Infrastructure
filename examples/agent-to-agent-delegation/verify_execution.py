"""The independent verifier: does this receipt execute *that* delegation, lawfully?

Two failures are easy to confuse and are kept apart here:

    the evidence is bad        the receipt does not verify, or does not bind
    the authority is missing   nobody signed for this step, or the signature
                               names a different action, or it has expired

A receipt with a perfect signature and no authority is INCONCLUSIVE, never PASS.
That is the whole of the authorization gap: a signature proves a key signed
bytes, and says nothing about permission.

    python verify_execution.py --bundle run/evidence/bound.bundle.json
    python verify_execution.py --bundle run/evidence/without-authorization.bundle.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import common

sys.path.insert(0, str(common.REPO / "packages" / "nti-three-domain"))

from nti_domain import authorization, delegation, receipts, replay, transport, trust, verify  # noqa: E402


def executor_trust_store() -> dict:
    """The verifier's own policy: which key may sign for which agent operator.

    In this demonstration both agents run under org:alpha, so one issuer entry
    holds both keys. In a real deployment the verifier would hold the delegate
    operator's key and nothing else.
    """
    keys = []
    for name in ("agent-executor", "agent-helper"):
        key = common.load_or_create_agent_key(name)
        keys.append(
            {
                "key_id": receipts.key_id_of(key),
                "public_key": key.public_key_hex(),
                "status": "active",
            }
        )
    return trust.validate(
        {
            "schema": trust.SCHEMA,
            "policy_id": "verifier:accepted-delegates:2026-12",
            "issuers": [{"issuer_id": common.ORG, "keys": keys}],
        }
    )


def verifier_signers() -> list[dict]:
    return common.read_json(common.POLICY / "approver-signers.json")["signers"]


def verify_bundle(path: Path, *, now_ms: int = common.NOW_MS, replay_path: Path | None = None) -> verify.Result:
    bundle = transport.read(path)
    receipt = bundle.receipt
    attachments = bundle.attachments

    signers = common.read_json(common.POLICY / "delegation-signers.json")["signers"]
    try:
        current = delegation.parse_checked(attachments.get("delegation"), signers=signers)
    except delegation.DelegationError as exc:
        # An unsigned or badly signed delegation under a policy that requires
        # signatures is a definite refusal. A structurally broken one is not.
        definite = str(exc).startswith(
            (delegation.UNSIGNED, delegation.BAD_SIGNATURE, delegation.UNKNOWN_SIGNER)
        )
        layer = verify.Layer(
            "delegation_signature",
            verify.FAIL if definite else verify.INCONCLUSIVE,
            [str(exc)],
        )
        return verify.Result(
            domain="agent-to-agent",
            receipt_id=receipt.get("receipt_id"),
            issuer=receipts.issuer_of(receipt),
            layers=[layer],
            evidence={"effect": {"status": "provider_claim_only", "confirmed": False}},
        )

    parent = None
    if attachments.get("parent_delegation"):
        try:
            parent = delegation.parse_checked(attachments["parent_delegation"], signers=signers)
        except delegation.DelegationError as exc:
            current_error = verify.Layer("delegation_signature", verify.FAIL, [str(exc)])
            return verify.Result(
                domain="agent-to-agent",
                receipt_id=receipt.get("receipt_id"),
                issuer=receipts.issuer_of(receipt),
                layers=[current_error],
                evidence={"effect": {"status": "provider_claim_only", "confirmed": False}},
            )

    # The verifier does not take the expected effect from the receipt. It takes
    # it from the delegation, and asks the receipt to match: otherwise a receipt
    # would be grading its own work.
    expected = current.expected_effect_digest
    result = verify.verify_receipt(
        receipt_path=common.write_json(common.RUN / "incoming" / f"{path.stem}.receipt.json", receipt),
        trust_store=executor_trust_store(),
        domain="agent-to-agent",
        expected_effect=expected,
        replay_store=replay.ReplayStore(
            replay_path or (common.RUN / "state" / f"verifier-{path.stem}.json"), policy="reject"
        ),
        authorization_request={
            "authorizations": attachments.get("authorizations") or None,
            "signers": verifier_signers(),
            "principal": current.delegate,
            "contract_id": current.contract_id,
            "arguments": current.expected_effect,
            "now_ms": now_ms,
        },
        effect_description=f"{common.OPERATION} of {current.expected_effect}",
    )

    result.layers.append(
        verify.Layer(
            "delegation_signature",
            verify.PASS,
            [],
            {"key_id": current.signature_key_id, "schema": current.raw.get("schema")},
        )
    )

    bound = delegation.bind_receipt(current, receipt)
    result.layers.append(
        verify.Layer(
            "delegation",
            verify.PASS if bound.ok else verify.FAIL,
            [] if bound.ok else [f"{bound.why}: {bound.detail}"],
            {"delegation_id": current.delegation_id, "parent": current.parent_delegation_id},
        )
    )

    decision = delegation.evaluate(
        current,
        delegate=current.delegate,
        operation=common.OPERATION,
        now_ms=now_ms,
        effect=current.expected_effect,
        parent=parent,
    )
    result.layers.append(
        verify.Layer(
            "delegation_scope",
            verify.PASS if decision.ok else verify.FAIL,
            [] if decision.ok else [f"{decision.why}: {decision.detail}"],
            {"operation": decision.operation, "units": decision.units},
        )
    )
    return result


def refusal_report(path: Path) -> dict:
    refusal = common.read_json(path)
    return {
        "schema": verify.REPORT_SCHEMA,
        "domain": "agent-to-agent",
        "receipt_id": None,
        "final_verdict": verify.INCONCLUSIVE,
        "exit_code": verify.EXIT_INCONCLUSIVE,
        "layers": {
            "execution_evidence": {
                "verdict": verify.INCONCLUSIVE,
                "reasons": [
                    f"the delegate refused to execute ({refusal['why']}), so there is no receipt to "
                    "verify: absence of evidence, not evidence of failure"
                ],
                "detail": refusal,
            }
        },
        "evidence": {"effect": {"status": "not_executed", "confirmed": False}},
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="verify an agent-to-agent execution bundle")
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--now-ms", type=int, default=common.NOW_MS)
    parser.add_argument("--replay-state", help="the verifier's own record of receipts it has accepted")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    common.ensure_dirs()

    path = Path(args.bundle)
    if path.suffix == ".json" and "refusal" in path.name:
        payload = refusal_report(path)
        common.write_json(common.REPORTS / f"{path.stem}.verdict.json", payload)
        print(json.dumps(payload, indent=2, sort_keys=True))
        return verify.EXIT_INCONCLUSIVE

    result = verify_bundle(
        path,
        now_ms=args.now_ms,
        replay_path=Path(args.replay_state) if args.replay_state else None,
    )
    result.save(common.REPORTS / f"{path.stem}.verdict.json")
    if args.as_json:
        print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    else:
        result.render()
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
