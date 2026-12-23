"""Agent A (planner) writes a delegation, and the person authorises one step.

Two documents, deliberately separate:

    the delegation    what A is willing to have done, with an expiry and a scope
    the authorisation what a named person signed for this exact action, once

A delegation alone says "someone may do this kind of thing". The authorisation
says "this action, with these arguments, until this moment". A receipt that is
bound to the first but not the second is not authorised, which is the gap this
domain exists to close.

    python delegate.py --scenario bound
    python delegate.py --scenario all
"""

from __future__ import annotations

import argparse
import sys

import common


def make_authorization(effect: dict = common.EFFECT, *, issued_at_ms: int = common.ISSUED_MS,
                       expires_at_ms: int = common.EXPIRES_MS, contract_id: str = common.CONTRACT,
                       principal: str = common.EXECUTOR):
    key, public = common.load_or_create_approver_key()
    return common.authorization.sign_authorization(
        principal=principal,
        contract_id=contract_id,
        arguments=effect,
        signer_name=common.APPROVER,
        signer_key=key,
        signer_public=public,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        reason="WO-4471",
    )


def scenario_bound() -> tuple[str, dict]:
    auth = make_authorization()
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0001",
        delegate=common.EXECUTOR,
        authorization_id=auth["id"],
    )
    return "bound", {"delegation": delegation, "authorization": auth}


def scenario_without_authorization() -> tuple[str, dict]:
    """A delegation with no authorisation behind it.

    This is the shape of the gap: everything else is in order, and nobody with
    authority ever agreed to this step.
    """
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0002", delegate=common.EXECUTOR, authorization_id=None
    )
    return "without-authorization", {"delegation": delegation, "authorization": None}


def scenario_authorization_for_another_action() -> tuple[str, dict]:
    """The person approved 10 units; the delegation asks for 2400."""
    approved = {"order_id": "ORD-1041", "units": 10, "destination": "NL-AMS-01"}
    auth = make_authorization(approved)
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0003", delegate=common.EXECUTOR, authorization_id=auth["id"]
    )
    return "authorization-for-another-action", {"delegation": delegation, "authorization": auth}


def scenario_expired() -> tuple[str, dict]:
    auth = make_authorization(issued_at_ms=common.NOW_MS - 7_200_000, expires_at_ms=common.NOW_MS - 3_600_000)
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0004",
        delegate=common.EXECUTOR,
        issued_at_ms=common.NOW_MS - 7_200_000,
        expires_at_ms=common.NOW_MS - 3_600_000,
        authorization_id=auth["id"],
    )
    return "expired", {"delegation": delegation, "authorization": auth}


def scenario_wrong_delegate() -> tuple[str, dict]:
    auth = make_authorization()
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0005", delegate=common.HELPER, authorization_id=auth["id"]
    )
    return "wrong-delegate", {"delegation": delegation, "authorization": auth}


def scenario_multistep() -> tuple[str, dict]:
    """Planner -> executor -> helper, each step narrower than the last.

    Narrowing the work changes the arguments, and an authorisation names exact
    arguments, so the narrower step needs its own. Reusing the wider approval
    would be exactly the substitution the action-authorisation rule forbids.
    """
    wider = make_authorization()
    narrowed_effect = {**common.EFFECT, "units": 1200}
    # The narrower step is authorised for the agent that will perform it, which
    # is the helper, not the executor that passed the work on.
    narrower = make_authorization(narrowed_effect, principal=common.HELPER)
    parent = common.delegation_document(
        delegation_id="dlg-2026-12-22-0006",
        delegate=common.EXECUTOR,
        authorization_id=wider["id"],
    )
    child = common.delegation_document(
        delegation_id="dlg-2026-12-22-0007",
        parent="dlg-2026-12-22-0006",
        delegator=common.EXECUTOR,
        delegate=common.HELPER,
        effect=narrowed_effect,
        max_units=1200,
        expires_at_ms=common.NOW_MS + 1_800_000,
        authorization_id=narrower["id"],
    )
    return "multistep", {
        "delegation": child,
        "parent": parent,
        "authorization": narrower,
        "parent_authorization": wider,
    }


def scenario_chain_too_wide() -> tuple[str, dict]:
    """A child that widens its parent: refused before anything executes."""
    auth = make_authorization()
    parent = common.delegation_document(
        delegation_id="dlg-2026-12-22-0008", delegate=common.EXECUTOR, authorization_id=auth["id"]
    )
    child = common.delegation_document(
        delegation_id="dlg-2026-12-22-0009",
        parent="dlg-2026-12-22-0008",
        delegator=common.EXECUTOR,
        delegate=common.HELPER,
        max_units=9000,
        expires_at_ms=common.EXPIRES_MS,
        authorization_id=auth["id"],
    )
    return "chain-too-wide", {"delegation": child, "parent": parent, "authorization": auth}


def scenario_unsigned() -> tuple[str, dict]:
    """A delegation nobody signed.

    Structurally perfect and cryptographically anonymous: whoever holds the
    transport could have written it, including the agent it authorises.
    """
    auth = make_authorization()
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0010", delegate=common.EXECUTOR, authorization_id=auth["id"]
    )
    return "unsigned-delegation", {"delegation": delegation, "authorization": auth, "unsigned": True}


def scenario_tampered() -> tuple[str, dict]:
    """Signed, then widened by one field after signing."""
    auth = make_authorization()
    delegation = common.delegation_document(
        delegation_id="dlg-2026-12-22-0011", delegate=common.EXECUTOR, authorization_id=auth["id"]
    )
    return "tampered-delegation", {"delegation": delegation, "authorization": auth, "tamper": True}


SCENARIOS = {
    "bound": scenario_bound,
    "unsigned-delegation": scenario_unsigned,
    "tampered-delegation": scenario_tampered,
    "without-authorization": scenario_without_authorization,
    "authorization-for-another-action": scenario_authorization_for_another_action,
    "expired": scenario_expired,
    "wrong-delegate": scenario_wrong_delegate,
    "multistep": scenario_multistep,
    "chain-too-wide": scenario_chain_too_wide,
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="agent A delegates one operation")
    parser.add_argument("--scenario", default="all", choices=(*SCENARIOS, "all"))
    args = parser.parse_args(argv)
    common.ensure_dirs()

    for actor in (common.EXECUTOR, common.HELPER):
        common.publish_public_key(common.agent_key_name(actor))
    _, approver_public = common.load_or_create_approver_key()
    common.write_json(common.POLICY / "approver-signers.json", {"signers": [common.approver_signer(approver_public)]})
    planner = common.planner_key()
    common.publish_public_key("agent-planner")
    common.write_json(
        common.POLICY / "delegation-signers.json",
        {"schema": "nti.delegation.signers/1", "signers": common.signers_for(planner)},
    )

    wanted = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    for name in wanted:
        label, document = SCENARIOS[name]()
        # Agent A signs every delegation it issues. An unsigned delegation is a
        # permission anybody on the transport could have written.
        unsigned = document.pop("unsigned", False)
        tamper = document.pop("tamper", False)
        document["delegation"] = common.sign_delegation(document["delegation"])
        if document.get("parent"):
            document["parent"] = common.sign_delegation(document["parent"])
        if unsigned:
            document["delegation"].pop("signature", None)
        if tamper:
            document["delegation"]["scope"]["max_units"] = 9000
        path = common.write_json(common.REQUESTS / f"{label}.json", document)
        print(f"agent A wrote {path.relative_to(common.HERE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
