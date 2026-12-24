"""Adversarial tests for the authorization model.

Each test here exists because something was wrong, or because a wrong answer was
reachable from a plausible input. They are signed with real keys and run through
the real evaluator: a test that mocks the verifier tests the mock.

The list of ways to get authority you were not given, which is what this file is:

* ask for a capability outside the scope (G1, measured at baseline);
* drop a bound the parent carried, so the child is wider than the parent;
* re-point a link at a different parent;
* re-point a whole chain at a different grant;
* loop a chain back on itself, or make it too deep;
* sign a link with a key other than the one it names;
* relabel a key in the receiver's keyring so a signature verifies "under" it;
* answer the revocation question from the document under examination;
* read a statement issued before the instant it is supposed to describe;
* let the issuer's status field stand in for evidence about the issuer;
* claim authorized execution without telling the verifier which admission rule
  it was judged against.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import pytest
from dilithium_py.ml_dsa import ML_DSA_87

from nti_conformance import authorization as authz
from nti_conformance import authorization_v7 as v7
from nti_conformance import grants
from nti_conformance.canonical import canonical_bytes, merkle_root, sha256_hex

ALG = "ML-DSA-87"

GATE_PK, GATE_SK = ML_DSA_87.keygen()
GRANT_PK, GRANT_SK = ML_DSA_87.keygen()
OPS_PK, OPS_SK = ML_DSA_87.keygen()
OTHER_PK, OTHER_SK = ML_DSA_87.keygen()


def kid(pk: bytes) -> str:
    return "sha256:" + sha256_hex(pk)


GATE_ID, GRANT_ID, OPS_ID, OTHER_ID = kid(GATE_PK), kid(GRANT_PK), kid(OPS_PK), kid(OTHER_PK)

AUTHORIZER = "org:example:authority"
OPS = "org:example:ops"
ACTOR = "agent:reports-reader@org:example"

AUTHORIZED_AT = "2027-05-01T09:00:00Z"
EXPIRES_AT = "2027-05-01T17:00:00Z"
ISSUED_AT = "2027-05-01T10:00:00Z"
RECORDED_AT = "2027-05-01T09:59:30Z"
STATE_ISSUED_AT = "2027-05-01T18:00:00Z"
LINK_ISSUED_AT = "2027-05-01T09:05:00Z"
LINK_EXPIRES_AT = "2027-05-01T16:00:00Z"

PARAMETERS = {"amount": 400, "resource": "report:2027-q1"}
PAYLOAD = sha256_hex(canonical_bytes(PARAMETERS))


PUBLIC_OF = {GRANT_SK: GRANT_PK, OPS_SK: OPS_PK, OTHER_SK: OTHER_PK, GATE_SK: GATE_PK}


def sign(sk, block: dict) -> dict:
    body = {k: v for k, v in block.items() if k != "signature"}
    body["signature"] = {
        "alg": ALG,
        "key_id": kid(PUBLIC_OF[sk]),
        "value": ML_DSA_87.sign(sk, canonical_bytes(body)).hex(),
    }
    return body


def verifier(alg, key, sig_hex, body) -> bool:
    if alg != ALG:
        return False
    try:
        return ML_DSA_87.verify(key, body, bytes.fromhex(sig_hex))
    except Exception:
        return False


def policy_doc(**overrides) -> dict:
    document = {
        "schema": "nti.policy/1",
        "policy_id": "policy:example:purchasing/1",
        "version": "1",
        "evaluate_authority_at": "authority-at-execution",
        "require_delegation_attestation": True,
        "max_delegation_depth": 4,
        "require_revocation_evidence": True,
        "unknown_scope_constraint": "report",
    }
    document.update(overrides)
    return document


def snapshot(revoked_at=None, issued_at=STATE_ISSUED_AT) -> dict:
    return sign(
        GRANT_SK,
        {
            "schema": "nti.authority-state/1",
            "authorizer_id": AUTHORIZER,
            "authorized_at": AUTHORIZED_AT,
            "expires_at": EXPIRES_AT,
            "revoked_at": revoked_at,
            "issued_at": issued_at,
        },
    )


def snapshot_ref(document: dict) -> str:
    return "sha256:" + sha256_hex(
        canonical_bytes({k: v for k, v in document.items() if k != "signature"})
    )


def grant(
    *,
    scope=None,
    subject=OPS,
    state=None,
    policy=None,
    schema="nti.authority/2",
    approved=PAYLOAD,
    authorized_at=AUTHORIZED_AT,
    expires_at=EXPIRES_AT,
) -> dict:
    block = {
        "schema": schema,
        "authorizer_id": AUTHORIZER,
        "authorizer_key_id": GRANT_ID,
        "approved_effect_digest": approved,
        "scope": scope if scope is not None else {"capability": "reports:read", "amount_max": 5000},
        "authorized_at": authorized_at,
        "expires_at": expires_at,
    }
    if schema == "nti.authority/2":
        block["subject_id"] = subject
        document = policy if policy is not None else policy_doc()
        block["policy"] = {
            "policy_id": document["policy_id"],
            "version": document["version"],
            "digest": v7.policy_digest(document),
            "evaluate_authority_at": document["evaluate_authority_at"],
        }
        block["revocation_ref"] = snapshot_ref(state) if state is not None else None
    block["authorization_id"] = grants.named_id(block, "authorization_id")
    return sign(GRANT_SK, block)


def link(
    *,
    parent,
    issuer=OPS,
    issuer_key=OPS_ID,
    sk=OPS_SK,
    subject=ACTOR,
    scope=None,
    issued_at=LINK_ISSUED_AT,
    expires_at=LINK_EXPIRES_AT,
) -> dict:
    body = {
        "schema": grants.DELEGATION_SCHEMA,
        "issuer_id": issuer,
        "issuer_key_id": issuer_key,
        "subject_id": subject,
        "scope": scope if scope is not None else {"capability": "reports:read", "amount_max": 1000},
        "issued_at": issued_at,
        "expires_at": expires_at,
        "parent_authorization_id": parent,
    }
    body["delegation_id"] = grants.named_id(body, "delegation_id")
    return sign(sk, body)


def receipt(authority, delegation=None, **overrides) -> dict:
    body = {
        "schema": "nti.receipt.pq/7",
        "receipt_id": "8f14e45f-ceea-467a-9c1e-000000000099",
        "issued_at": ISSUED_AT,
        "action": {
            "actor": ACTOR,
            "signer_id": "org:example",
            "capability_id": "reports:read",
            "capability_token_ref": "auth:" + sha256_hex(b"token"),
            "parameters": PARAMETERS,
            "payload_hash": PAYLOAD,
        },
        "decision": "Allow",
        "observed_status": {
            "reported_mode": "status_read",
            "reason_code": "executed",
            "source_id": "status:example:authority-registry",
            "response_digest": "c" * 64,
            "revoked_at": None,
            "recorded_at": RECORDED_AT,
        },
        "authority": authority,
        "delegation": delegation if delegation is not None else [],
    }
    body.update(overrides)
    leaves = [
        sha256_hex(canonical_bytes(body["action"])),
        sha256_hex(canonical_bytes({"decision": body["decision"]})),
        sha256_hex(canonical_bytes(body["observed_status"])),
        sha256_hex(canonical_bytes({"receipt_id": body["receipt_id"], "issued_at": body["issued_at"]})),
        sha256_hex(canonical_bytes(body["authority"])),
        sha256_hex(canonical_bytes({"delegation": body["delegation"]})),
    ]
    body["merkle_root"] = merkle_root(leaves)
    return sign(GATE_SK, body)


def admission(**overrides) -> dict:
    document = {
        "schema": "nti.admission/1",
        "admission_id": "admission:example:supplier-a/1",
        "trusted_authorizers": [{"authorizer_id": AUTHORIZER, "key_id": GRANT_ID}],
        "required_dimensions": [
            "authority_validity",
            "capability_validity",
            "delegation_validity",
            "revocation_status",
            "policy_compliance",
            "authorization_decision",
            "expected_effect_match",
            "observed_execution_effect",
            "evaluation_time_validity",
        ],
    }
    document.update(overrides)
    return document


def keys(*pairs) -> dict:
    out = {GRANT_ID: GRANT_PK}
    for pk in pairs:
        out[kid(pk)] = pk
    return out


def state_obj(document: dict):
    """Load a snapshot the way a receiver does, so its signature is really checked."""
    if document is None:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
        json.dump(document, handle)
        name = handle.name
    try:
        return authz.load_authority_state(name, verifier, None, {GRANT_ID: GRANT_PK})
    finally:
        os.unlink(name)


def evaluate(document, *, keyring=None, policy=None, admission_policy="default", state=None, **kwargs):
    return authz.evaluate(
        document,
        integrity="PASS",
        authority_verdict="PASS",
        signature_verdict="PASS",
        keys=keys(OPS_PK, GATE_PK) if keyring is None else keyring,
        verifier=verifier,
        policy_document=policy if policy is not None else policy_doc(),
        admission_policy=admission() if admission_policy == "default" else admission_policy,
        authority_state=state_obj(state),
        signer_key_id=GATE_ID,
        **kwargs,
    )


def state_of(report, name) -> str:
    return report.claims[name].state


# --------------------------------------------------------------------------
# Scope: the capability the action asks for, and the bounds it must respect.
# --------------------------------------------------------------------------


def test_a_capability_outside_the_scope_is_contradicted() -> None:
    """G1. At baseline `scope` was never read, so this receipt passed."""
    verdict = grants.scope_admits(
        {"capability": "reports:read", "amount_max": 5000}, "transfers:write", PARAMETERS
    )
    assert verdict.state == authz.CONTRADICTED
    assert "reports:read" in verdict.reasons[0]


def test_dropping_a_bound_widens_the_grant() -> None:
    ok, problems = grants.scope_covers(
        {"capability": "reports:read", "amount_max": 5000}, {"capability": "reports:read"}
    )
    assert not ok, "a child that drops amount_max is unbounded where the parent was bounded"
    assert "amount_max" in problems[0]


def test_adding_a_bound_the_parent_lacked_is_narrowing() -> None:
    ok, problems = grants.scope_covers(
        {"capability": "reports:read", "amount_max": 5000},
        {"capability": "reports:read", "amount_max": 100, "region_one_of": ["eu"]},
    )
    assert ok, problems


def test_a_wider_numeric_bound_is_refused() -> None:
    ok, problems = grants.scope_covers({"amount_max": 100}, {"amount_max": 5000})
    assert not ok and "widens" in problems[0]


def test_a_different_value_for_an_unknown_constraint_is_refused() -> None:
    """This verifier does not know what `tier` means, so it will not accept a change."""
    ok, problems = grants.scope_covers({"tier": "gold"}, {"tier": "platinum"})
    assert not ok
    assert "equality is required" in problems[0]


def test_an_unevaluable_constraint_is_a_gap_and_not_a_pass() -> None:
    verdict = grants.scope_admits(
        {"capability": "reports:read", "region_one_of": ["eu", "in"]}, "reports:read", PARAMETERS
    )
    assert verdict.state == authz.NOT_ESTABLISHED
    assert verdict.unevaluated


def test_the_action_is_judged_against_the_narrowest_scope() -> None:
    """The grant allows 5000 and the chain narrows it to 100; the action spends 400."""
    live = snapshot()
    authority = grant(scope={"capability": "reports:read", "amount_max": 5000}, state=live)
    tight = link(
        parent=authority["authorization_id"],
        scope={"capability": "reports:read", "amount_max": 100},
    )
    report = evaluate(receipt(authority, [tight]), state=live)
    assert state_of(report, "delegation_validity") == authz.ESTABLISHED
    assert state_of(report, "capability_validity") == authz.CONTRADICTED
    assert report.authorized_execution == authz.CONTRADICTED


# --------------------------------------------------------------------------
# Delegation: continuity, binding, depth, cycles, signatures.
# --------------------------------------------------------------------------


def test_a_repointed_parent_breaks_the_link() -> None:
    live = snapshot()
    authority = grant(state=live)
    good = link(parent=authority["authorization_id"])
    other_grant = grant(state=live, subject="org:example:elsewhere")
    moved = dict(good)
    moved["parent_authorization_id"] = other_grant["authorization_id"]
    moved = sign(OPS_SK, moved)
    report = evaluate(receipt(authority, [moved]), state=live)
    assert state_of(report, "delegation_validity") == authz.CONTRADICTED
    assert "bound to a different parent" in report.claims["delegation_validity"].basis


def test_a_link_signed_by_another_key_is_refused() -> None:
    live = snapshot()
    authority = grant(state=live)
    forged = link(parent=authority["authorization_id"], issuer_key=GRANT_ID, sk=OTHER_SK)
    report = evaluate(receipt(authority, [forged]), state=live)
    assert state_of(report, "delegation_validity") == authz.CONTRADICTED


def test_a_cycle_is_refused() -> None:
    live = snapshot()
    authority = grant(state=live)
    first = link(parent=authority["authorization_id"], subject=OPS)
    back = link(parent=first["delegation_id"], subject=OPS)
    report = evaluate(receipt(authority, [first, back]), state=live)
    assert state_of(report, "delegation_validity") == authz.CONTRADICTED
    assert "cycle" in report.claims["delegation_validity"].basis


def test_depth_beyond_the_limit_is_refused() -> None:
    live = snapshot()
    authority = grant(state=live)
    chain = []
    parent = authority["authorization_id"]
    for index in range(4):
        step = link(parent=parent, subject=f"org:example:hop{index}" if index < 3 else ACTOR)
        chain.append(step)
        parent = step["delegation_id"]
    report = evaluate(receipt(authority, chain), state=live, max_depth=2)
    assert state_of(report, "delegation_validity") == authz.CONTRADICTED
    assert "limit is 2" in report.claims["delegation_validity"].basis


def test_a_chain_that_does_not_reach_the_actor_is_refused() -> None:
    live = snapshot()
    authority = grant(state=live, subject=OPS)
    report = evaluate(receipt(authority, []), state=live)
    assert state_of(report, "delegation_validity") == authz.CONTRADICTED
    assert "did not reach the principal that acted" in report.claims["delegation_validity"].basis


def test_an_unkeyed_link_is_a_gap_not_a_forgery() -> None:
    live = snapshot()
    authority = grant(state=live)
    unkeyed = link(parent=authority["authorization_id"], issuer_key=OTHER_ID, sk=OTHER_SK)
    report = evaluate(receipt(authority, [unkeyed]), state=live, keyring={GRANT_ID: GRANT_PK})
    assert state_of(report, "delegation_validity") == authz.NOT_ESTABLISHED


# --------------------------------------------------------------------------
# The receiver's own keyring.
# --------------------------------------------------------------------------


def test_a_relabelled_key_is_refused_by_the_keyring(tmp_path: Path) -> None:
    """The id is a commitment. An entry whose id is not its key's digest is dropped."""
    document = {
        "schema": "nti.keyring/1",
        "keys": [{"key_id": GRANT_ID, "public_key": OTHER_PK.hex()}],
    }
    path = tmp_path / "keyring.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    loaded, problems = v7.load_keyring(path)
    assert loaded == {}
    assert problems and "hashes to" in problems[0]


def test_a_well_formed_keyring_entry_is_accepted(tmp_path: Path) -> None:
    document = {"schema": "nti.keyring/1", "keys": [{"key_id": GRANT_ID, "public_key": GRANT_PK.hex()}]}
    path = tmp_path / "keyring.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    loaded, problems = v7.load_keyring(path)
    assert problems == [] and loaded == {GRANT_ID: GRANT_PK}


# --------------------------------------------------------------------------
# The grant itself.
# --------------------------------------------------------------------------


def test_a_seven_receipt_will_not_accept_an_authority_one_grant() -> None:
    live = snapshot()
    authority = grant(state=live, schema="nti.authority/1")
    report = evaluate(receipt(authority, []), state=live)
    assert state_of(report, "authority_validity") == authz.CONTRADICTED
    assert "rule set it names" in report.claims["authority_validity"].basis


def test_a_grant_without_a_subject_is_not_established() -> None:
    live = snapshot()
    authority = grant(state=live)
    authority = {k: v for k, v in authority.items() if k != "subject_id"}
    authority["authorization_id"] = grants.named_id(authority, "authorization_id")
    authority = sign(GRANT_SK, authority)
    report = evaluate(receipt(authority, []), state=live)
    assert state_of(report, "authority_validity") == authz.NOT_ESTABLISHED
    assert "who it was granted to" in report.claims["authority_validity"].basis


def test_a_grant_read_before_it_existed_is_contradicted() -> None:
    live = snapshot()
    authority = grant(state=live, authorized_at="2027-05-01T10:30:00Z")
    report = evaluate(receipt(authority, []), state=live)
    assert state_of(report, "authority_validity") == authz.CONTRADICTED


def test_a_grant_with_a_tampered_content_address_is_contradicted() -> None:
    live = snapshot()
    authority = grant(state=live)
    authority["scope"] = {"capability": "transfers:write", "amount_max": 5000}
    report = evaluate(receipt(authority, []), state=live)
    assert state_of(report, "authority_validity") == authz.CONTRADICTED
    assert "does not match its content" in report.claims["authority_validity"].basis


# --------------------------------------------------------------------------
# Revocation and time.
# --------------------------------------------------------------------------


def test_a_statement_issued_before_the_instant_is_not_evidence_about_it() -> None:
    early = snapshot(issued_at="2027-05-01T09:00:00Z")
    authority = grant(state=early)
    report = evaluate(receipt(authority, []), state=early)
    assert state_of(report, "revocation_status") == authz.NOT_ESTABLISHED
    assert "cannot say what was true at that instant" in report.claims["revocation_status"].basis


def test_the_issuers_own_status_field_cannot_answer_the_revocation_question() -> None:
    """The status block is written by the party whose decision is under examination."""
    live = snapshot()
    authority = grant(state=live)
    document = receipt(authority, [])
    document["observed_status"] = dict(document["observed_status"], reason_code="revoked", revoked_at=None)
    document = sign(GATE_SK, document)
    report = evaluate(document, state=None)
    assert state_of(report, "revocation_status") == authz.NOT_ESTABLISHED
    assert state_of(report, "evaluation_time_validity") == authz.NOT_ESTABLISHED


def test_withdrawal_at_the_instant_is_a_contradiction() -> None:
    withdrawn = snapshot(revoked_at=RECORDED_AT)
    authority = grant(state=withdrawn)
    report = evaluate(receipt(authority, []), state=withdrawn)
    assert state_of(report, "revocation_status") == authz.CONTRADICTED
    assert state_of(report, "evaluation_time_validity") == authz.CONTRADICTED


def test_withdrawal_after_the_instant_leaves_the_decision_standing() -> None:
    later = snapshot(revoked_at="2027-05-01T09:59:31Z")
    authority = grant(state=later)
    report = evaluate(receipt(authority, []), state=later)
    assert state_of(report, "revocation_status") == authz.ESTABLISHED
    assert state_of(report, "evaluation_time_validity") == authz.ESTABLISHED


def test_the_instant_is_not_invented_when_the_policy_names_one_that_is_absent() -> None:
    live = snapshot()
    document = policy_doc(evaluate_authority_at="authority-at-acceptance", require_delegation_attestation=False)
    authority = grant(state=live, policy=document, subject=ACTOR)
    report = evaluate(receipt(authority, []), policy=document, state=live)
    assert report.instant is None
    assert state_of(report, "evaluation_time_validity") == authz.NOT_ESTABLISHED
    assert report.time["verification_time_used"] is False
    assert "acceptance.accepted_at" in report.time["instant_source"]


def test_the_same_bytes_answer_differently_under_two_policies() -> None:
    """EMILIA's case, in the /7 rule set: withdrawn at 10:15, accepted at 10:30."""
    withdrawn = snapshot(revoked_at="2027-05-01T10:15:00Z")
    by_signing = policy_doc(evaluate_authority_at="authority-at-signing", require_delegation_attestation=False)
    authority_signing = grant(state=withdrawn, policy=by_signing, subject=ACTOR)
    accepted = receipt(
        authority_signing,
        [],
        acceptance={"accepted_at": "2027-05-01T10:30:00Z", "accepted_by": "org:supplier-a"},
    )
    under_signing = evaluate(accepted, policy=by_signing, state=withdrawn)
    assert state_of(under_signing, "revocation_status") == authz.ESTABLISHED
    assert under_signing.authorized_execution == authz.ESTABLISHED

    by_acceptance = policy_doc(evaluate_authority_at="authority-at-acceptance", require_delegation_attestation=False)
    authority_acceptance = grant(state=withdrawn, policy=by_acceptance, subject=ACTOR)
    accepted_at = receipt(
        authority_acceptance,
        [],
        acceptance={"accepted_at": "2027-05-01T10:30:00Z", "accepted_by": "org:supplier-a"},
    )
    under_acceptance = evaluate(accepted_at, policy=by_acceptance, state=withdrawn)
    assert state_of(under_acceptance, "revocation_status") == authz.CONTRADICTED
    assert under_acceptance.authorized_execution == authz.CONTRADICTED


# --------------------------------------------------------------------------
# The action and its parameters.
# --------------------------------------------------------------------------


def test_parameters_must_hash_to_the_bound_payload() -> None:
    live = snapshot()
    authority = grant(state=live)
    document = receipt(authority, [])
    document["action"] = dict(document["action"], parameters={"amount": 1})
    document = sign(GATE_SK, document)
    report = evaluate(document, state=live)
    assert state_of(report, "capability_validity") == authz.CONTRADICTED
    assert "do not hash to the payload" in report.claims["capability_validity"].basis


def test_a_policy_that_refuses_unevaluated_constraints_turns_a_gap_into_a_failure() -> None:
    live = snapshot()
    strict = policy_doc(unknown_scope_constraint="refuse")
    authority = grant(
        state=live, policy=strict, scope={"capability": "reports:read", "region_one_of": ["eu"]}
    )
    report = evaluate(receipt(authority, []), policy=strict, state=live)
    assert state_of(report, "policy_compliance") == authz.CONTRADICTED


# --------------------------------------------------------------------------
# The receiver's admission, and what a PASS may be read as.
# --------------------------------------------------------------------------


def test_authorized_execution_is_not_established_without_an_admission_policy() -> None:
    live = snapshot()
    document = policy_doc(require_delegation_attestation=False)
    authority = grant(state=live, subject=ACTOR, policy=document)
    report = evaluate(receipt(authority, []), state=live, admission_policy=None, policy=document)
    assert state_of(report, "receiver_admission") == authz.NOT_ESTABLISHED
    assert report.authorized_execution == authz.NOT_ESTABLISHED
    assert report.admission["admitted"] == "not_established"


def test_a_receiver_that_does_not_accept_the_authorizer_says_so() -> None:
    live = snapshot()
    authority = grant(state=live)
    report = evaluate(
        receipt(authority, []),
        state=live,
        admission_policy=admission(trusted_authorizers=[{"authorizer_id": "org:other:authority"}]),
    )
    assert state_of(report, "receiver_admission") == authz.CONTRADICTED
    assert "accepts neither" in report.claims["receiver_admission"].basis


def test_a_pinned_policy_the_grant_does_not_name_is_refused() -> None:
    live = snapshot()
    authority = grant(state=live)
    report = evaluate(
        receipt(authority, []),
        state=live,
        admission_policy=admission(required_policy_digest="sha256:" + "0" * 64),
    )
    assert state_of(report, "receiver_admission") == authz.CONTRADICTED


def test_the_report_says_which_rule_set_it_answered_under() -> None:
    live = snapshot()
    authority = grant(state=live)
    report = evaluate(receipt(authority, []), state=live)
    assert report.as_dict()["rule_set"] == list(authz.DIMENSIONS_V7)
    assert len(report.as_dict()["dimensions"]) == 13


def test_a_five_receipt_still_answers_eight_questions() -> None:
    """The new dimensions do not leak into a revision that was already written down."""
    report = authz.evaluate(
        {"schema": "nti.receipt.pq/5", "issued_at": ISSUED_AT},
        integrity="PASS",
        authority_verdict="PASS",
    )
    assert set(report.as_dict()["dimensions"]) == set(authz.DIMENSIONS)
    assert "delegation_validity" not in report.as_dict()["dimensions"]
    assert report.as_dict()["rule_set"] == list(authz.DIMENSIONS)
