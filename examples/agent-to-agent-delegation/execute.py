"""Agent B (executor) evaluates a delegation, then acts, then signs.

The order matters and is the point of this file:

    1. read the delegation and the authorisation that came with it
    2. decide whether both allow this exact step, before touching anything
    3. only then perform the operation
    4. sign a receipt that commits to what was actually done

If step 2 fails, B writes a refusal and no receipt. An agent that executes first
and asks afterwards has already done the thing, and no receipt can undo it.

    python execute.py --scenario bound
    python execute.py --scenario all
"""

from __future__ import annotations

import argparse
import json
import sys

import common

sys.path.insert(0, str(common.REPO / "packages" / "nti-three-domain"))

from nti_domain import authorization, delegation, receipts, transport  # noqa: E402

RECEIPT_IDS = {
    "bound": "9a51c000-2000-4000-8000-000000000001",
    "without-authorization": "9a51c000-2000-4000-8000-000000000002",
    "authorization-for-another-action": "9a51c000-2000-4000-8000-000000000003",
    "expired": "9a51c000-2000-4000-8000-000000000004",
    "wrong-delegate": "9a51c000-2000-4000-8000-000000000005",
    "multistep": "9a51c000-2000-4000-8000-000000000006",
    "chain-too-wide": "9a51c000-2000-4000-8000-000000000007",
    "beyond-authority": "9a51c000-2000-4000-8000-000000000008",
    "unsigned-delegation": "9a51c000-2000-4000-8000-000000000009",
    "tampered-delegation": "9a51c000-2000-4000-8000-00000000000a",
}

# Scenarios in which the executing agent is deliberately broken: it acts without
# checking. The evidence it produces is what the verifier has to catch.
NONCOMPLIANT = {"beyond-authority", "tampered-delegation"}

# One scenario simulates an agent that ignores its scope: it is given a
# delegation for 2400 units and signs a receipt for 9000. The verifier must catch
# that, and the receipt alone gives it nothing to catch it with.
OVERRIDES = {
    "beyond-authority": {**common.EFFECT, "units": 9000},
}

# The two chained cases are executed by the agent the child names, which is the
# helper: a delegation is only usable by the delegate it names.
ACTORS = {
    "multistep": common.HELPER,
    "chain-too-wide": common.HELPER,
}


def evaluate_request(request: dict, *, actor: str, now_ms: int, override_effect: dict | None = None):
    """Decide whether to act, and say why not when the answer is no."""
    # The executor's own policy: which keys may issue a delegation at all.
    signers = common.read_json(common.POLICY / "delegation-signers.json")["signers"]
    try:
        current = delegation.parse_checked(request["delegation"], signers=signers)
    except delegation.DelegationError as exc:
        return None, delegation.Decision(False, delegation.MALFORMED, str(exc))
    parent = None
    if request.get("parent"):
        try:
            parent = delegation.parse_checked(request["parent"], signers=signers)
        except delegation.DelegationError as exc:
            return None, delegation.Decision(False, delegation.PARENT_MISMATCH, str(exc))

    effect = override_effect if override_effect is not None else current.expected_effect
    decision = delegation.evaluate(
        current,
        delegate=actor,
        operation=common.OPERATION,
        now_ms=now_ms,
        effect=effect,
        parent=parent,
    )
    if not decision.ok:
        return current, decision

    # The delegation is A's document. Whether anyone with authority signed for
    # this step is a separate question with a separate answer.
    signers = common.read_json(common.POLICY / "approver-signers.json")["signers"]
    authority = authorization.check(
        authorizations_presented=[request["authorization"]] if request.get("authorization") else None,
        signers=signers,
        principal=actor,
        contract_id=current.contract_id,
        arguments=effect,
        now_ms=now_ms,
    )
    if not authority.holds:
        return current, delegation.Decision(False, authority.why, authority.detail)
    return current, decision


def perform(effect: dict) -> dict:
    """The operation itself. A stand-in for real work, and labelled as one."""
    return {"units_fulfilled": effect.get("units", 0), "destination": effect.get("destination")}


def run_scenario(name: str, *, actor: str = common.EXECUTOR, now_ms: int = common.NOW_MS,
                 override_effect: dict | None = None, receipt_id: str | None = None,
                 noncompliant: bool = False) -> dict:
    """Execute one scenario.

    `noncompliant` exists for one purpose: producing the evidence a broken or
    malicious agent would produce, so the verifier can be shown catching it. It
    skips the executor's own checks and is never a way to make something pass.
    """
    source = "bound" if name == "beyond-authority" else name
    request = common.read_json(common.REQUESTS / f"{source}.json")
    if override_effect is None:
        override_effect = OVERRIDES.get(name)
    if noncompliant:
        current = delegation.parse(request["delegation"])
        decision = delegation.Decision(
            True, "checks_skipped",
            "the executing agent did not evaluate its delegation before acting",
        )
    else:
        current, decision = evaluate_request(
            request, actor=actor, now_ms=now_ms, override_effect=override_effect
        )

    if not decision.ok:
        refusal = {
            "schema": "nti.execution.refusal/1",
            "scenario": name,
            "executed": False,
            "why": decision.why,
            "detail": decision.detail,
            "note": "no receipt was produced because nothing was executed",
        }
        common.write_json(common.EVIDENCE / f"{name}.refusal.json", refusal)
        return refusal

    effect = override_effect if override_effect is not None else current.expected_effect
    outcome = perform(effect)
    key = common.load_or_create_agent_key(common.agent_key_name(actor))
    receipt = common.execution_receipt(
        key=key,
        delegation=request["delegation"],
        effect=effect,
        actor=actor,
        receipt_id=receipt_id or RECEIPT_IDS.get(name, "9a51c000-2000-4000-8000-0000000000ff"),
    )
    attachments = {
        "delegation": request["delegation"],
        "authorizations": [request["authorization"]] if request.get("authorization") else [],
    }
    if request.get("parent"):
        attachments["parent_delegation"] = request["parent"]
    bundle = transport.Bundle(
        domain="agent-to-agent",
        receipt=receipt,
        attachments=attachments,
        created_at="2026-12-22T08:01:00Z",
        producer=common.ORG,
    )
    common.write_json(common.EVIDENCE / f"{name}.bundle.json", bundle.as_dict())
    common.write_json(common.EVIDENCE / f"{name}.outcome.json", {
        "schema": "nti.execution.outcome/1",
        "scenario": name,
        "executed": True,
        "operation": common.OPERATION,
        "outcome": outcome,
        "note": "the executor's own record of what it did; it is a claim until someone else observes it",
    })
    return {"executed": True, "bundle": str((common.EVIDENCE / f"{name}.bundle.json").relative_to(common.HERE))}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="agent B executes a delegation")
    parser.add_argument("--scenario", default="all")
    parser.add_argument("--actor", default=common.EXECUTOR)
    parser.add_argument("--now-ms", type=int, default=common.NOW_MS)
    parser.add_argument("--override-effect", help="JSON effect, to simulate an agent that ignores its scope")
    parser.add_argument(
        "--simulate-noncompliant-agent", action="store_true",
        help="skip the executor's own checks, to produce evidence a broken agent would produce",
    )
    args = parser.parse_args(argv)
    common.ensure_dirs()

    names = list(RECEIPT_IDS) if args.scenario == "all" else [args.scenario]
    override = json.loads(args.override_effect) if args.override_effect else None
    for name in names:
        actor = ACTORS.get(name, args.actor)
        result = run_scenario(
            name,
            actor=actor,
            now_ms=args.now_ms,
            override_effect=override,
            noncompliant=args.simulate_noncompliant_agent and name in NONCOMPLIANT,
        )
        if result["executed"]:
            print(f"{name}: executed, receipt in {result['bundle']}")
        else:
            print(f"{name}: refused ({result['why']}) - {result['detail']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
