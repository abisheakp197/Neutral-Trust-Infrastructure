"""Delegation scope, time, chain and receipt binding."""

from __future__ import annotations

import pytest

from nti_domain import delegation, receipts

EFFECT = {"order_id": "ORD-1041", "units": 2400}


def document(**overrides):
    base = {
        # The unsigned form is v1; signing promotes it to v2.
        "schema": delegation.SCHEMA_V1,
        "delegation_id": "dlg-1",
        "parent_delegation_id": None,
        "delegator": "agent:planner@org:alpha",
        "delegate": "agent:executor@org:alpha",
        "scope": {"contract_id": "contract:supply", "operations": ["fulfil"], "max_units": 2400},
        "expected_effect": EFFECT,
        "expected_effect_digest": receipts.digest_of_effect(EFFECT),
        "authorization_id": "sha256:" + "a" * 64,
        "issued_at_ms": 1000,
        "expires_at_ms": 2000,
    }
    base.update(overrides)
    return base


def evaluate(**overrides):
    parsed = delegation.parse(document())
    kwargs = dict(delegate="agent:executor@org:alpha", operation="fulfil", now_ms=1500, effect=EFFECT)
    kwargs.update(overrides)
    return delegation.evaluate(parsed, **kwargs)


def test_an_execution_inside_the_delegation_binds():
    decision = evaluate()
    assert decision.ok
    assert decision.why == delegation.BOUND


def test_another_agent_cannot_use_it():
    decision = evaluate(delegate="agent:other@org:alpha")
    assert not decision.ok
    assert decision.why == delegation.NOT_THE_DELEGATE


def test_an_operation_outside_the_scope_is_refused():
    decision = evaluate(operation="delete")
    assert not decision.ok
    assert decision.why == delegation.OPERATION_NOT_IN_SCOPE


def test_an_expired_delegation_is_refused():
    decision = evaluate(now_ms=2000)
    assert not decision.ok
    assert decision.why == delegation.EXPIRED


def test_a_delegation_that_has_not_started_is_refused():
    decision = evaluate(now_ms=999)
    assert not decision.ok
    assert decision.why == delegation.NOT_YET_VALID


def test_an_effect_that_is_not_the_expected_one_is_refused():
    decision = evaluate(effect={"order_id": "ORD-1041", "units": 2400, "currency": "EUR"})
    assert not decision.ok
    assert decision.why == "effect_does_not_match_delegation"


def test_more_units_than_allowed_is_refused():
    bigger = {"order_id": "ORD-1041", "units": 9000}
    parsed = delegation.parse(
        document(expected_effect=bigger, expected_effect_digest=receipts.digest_of_effect(bigger))
    )
    decision = delegation.evaluate(
        parsed, delegate="agent:executor@org:alpha", operation="fulfil", now_ms=1500, effect=bigger
    )
    assert not decision.ok
    assert decision.why == delegation.SCOPE_EXCEEDED


def test_a_delegation_already_executed_is_refused():
    decision = evaluate(used=("dlg-1",))
    assert not decision.ok
    assert decision.why == delegation.ALREADY_USED


def test_a_document_whose_digest_does_not_describe_its_effect_is_malformed():
    with pytest.raises(delegation.DelegationError, match="delegation_expected_effect"):
        delegation.parse(document(expected_effect_digest="0" * 64))


def test_a_document_missing_a_field_is_malformed():
    broken = document()
    del broken["delegate"]
    with pytest.raises(delegation.DelegationError, match="missing delegate"):
        delegation.parse(broken)


def test_an_inverted_window_is_malformed():
    with pytest.raises(delegation.DelegationError, match="not after"):
        delegation.parse(document(issued_at_ms=2000, expires_at_ms=1000))


def test_a_child_delegation_must_stay_inside_its_parent():
    parent = delegation.parse(document(delegation_id="dlg-parent"))
    child_doc = document(
        delegation_id="dlg-child",
        parent_delegation_id="dlg-parent",
        delegator="agent:executor@org:alpha",
        delegate="agent:helper@org:alpha",
        expires_at_ms=5000,
    )
    with pytest.raises(delegation.DelegationError, match="outlives its parent"):
        delegation.chain([parent.raw, child_doc])


def test_a_child_issued_by_someone_the_parent_did_not_delegate_to_is_refused():
    parent = delegation.parse(document(delegation_id="dlg-parent"))
    child_doc = document(
        delegation_id="dlg-child",
        parent_delegation_id="dlg-parent",
        delegator="agent:impostor@org:alpha",
        delegate="agent:helper@org:alpha",
        expires_at_ms=1800,
    )
    with pytest.raises(delegation.DelegationError, match="delegates to"):
        delegation.chain([parent.raw, child_doc])


def test_a_valid_two_step_chain_parses():
    parent_doc = document(delegation_id="dlg-parent")
    child_doc = document(
        delegation_id="dlg-child",
        parent_delegation_id="dlg-parent",
        delegator="agent:executor@org:alpha",
        delegate="agent:helper@org:alpha",
        expires_at_ms=1800,
        scope={"contract_id": "contract:supply", "operations": ["fulfil"], "max_units": 1000},
    )
    parsed = delegation.chain([parent_doc, child_doc])
    assert [item.delegation_id for item in parsed] == ["dlg-parent", "dlg-child"]


def test_a_receipt_for_another_delegation_is_not_evidence_about_this_one():
    parsed = delegation.parse(document())
    receipt = {"action": {
        "actor": "agent:executor@org:alpha", "capability_id": "contract:supply",
        "capability_token_ref": "dlg-OTHER", "payload_hash": receipts.digest_of_effect(EFFECT),
        "signer_id": "org:alpha"}}
    decision = delegation.bind_receipt(parsed, receipt)
    assert not decision.ok
    assert decision.why == delegation.UNKNOWN_DELEGATION


def test_a_receipt_that_commits_to_another_effect_is_not_bound():
    parsed = delegation.parse(document())
    receipt = {"action": {
        "actor": "agent:executor@org:alpha", "capability_id": "contract:supply",
        "capability_token_ref": "dlg-1", "payload_hash": "0" * 64, "signer_id": "org:alpha"}}
    decision = delegation.bind_receipt(parsed, receipt)
    assert not decision.ok
    assert decision.why == "effect_does_not_match_delegation"


def test_a_matching_receipt_binds():
    parsed = delegation.parse(document())
    receipt = {"action": {
        "actor": "agent:executor@org:alpha", "capability_id": "contract:supply",
        "capability_token_ref": "dlg-1", "payload_hash": receipts.digest_of_effect(EFFECT),
        "signer_id": "org:alpha"}}
    decision = delegation.bind_receipt(parsed, receipt)
    assert decision.ok
    assert decision.why == delegation.BOUND


# -- signing -------------------------------------------------------------

from ube_foundation import PqcKeyPair  # noqa: E402

PLANNER = PqcKeyPair()


def signed(**overrides):
    return delegation.sign(document(**overrides), key=PLANNER)


def test_signing_moves_the_document_to_schema_2_and_records_the_key():
    document_ = signed()
    assert document_["schema"] == delegation.SCHEMA == "nti.delegation/2"
    assert document_["signature"]["alg"] == "ML-DSA-87"
    assert document_["signature"]["key_id"] == receipts.key_id_of(PLANNER)
    assert delegation.parse(document_).signed is True


def test_a_signed_delegation_parses_when_the_signer_is_known():
    signers = {receipts.key_id_of(PLANNER): PLANNER.public_key_hex()}
    parsed = delegation.parse_checked(signed(), signers=signers)
    assert parsed.signed is True
    assert parsed.delegation_id == "dlg-1"


def test_an_unsigned_delegation_is_refused_when_a_signature_is_required():
    with pytest.raises(delegation.DelegationError, match="delegation_is_unsigned"):
        delegation.parse_checked(document(), signers={}, require_signature=True)


def test_an_unsigned_delegation_is_accepted_when_the_receiver_does_not_require_one():
    assert delegation.parse_checked(document(), signers={}, require_signature=False).signed is False


def test_a_delegation_widened_after_signing_does_not_verify():
    tampered = signed()
    tampered["scope"]["max_units"] = 9000
    signers = {receipts.key_id_of(PLANNER): PLANNER.public_key_hex()}
    with pytest.raises(delegation.DelegationError, match="delegation_signature_does_not_verify"):
        delegation.parse_checked(tampered, signers=signers)


def test_a_delegation_signed_by_a_stranger_is_refused():
    stranger = PqcKeyPair()
    document_ = delegation.sign(document(), key=stranger)
    signers = {receipts.key_id_of(PLANNER): PLANNER.public_key_hex()}
    with pytest.raises(delegation.DelegationError, match="delegation_signer_not_known"):
        delegation.parse_checked(document_, signers=signers)


def test_a_signature_over_a_different_body_does_not_transfer():
    """A signature is over the bytes it signs, not over a document id."""
    first = signed(delegation_id="dlg-1")
    second = signed(delegation_id="dlg-2")
    second["signature"] = first["signature"]
    signers = {receipts.key_id_of(PLANNER): PLANNER.public_key_hex()}
    with pytest.raises(delegation.DelegationError, match="delegation_signature_does_not_verify"):
        delegation.parse_checked(second, signers=signers)


def test_signing_does_not_mutate_the_input_document():
    original = document()
    delegation.sign(original, key=PLANNER)
    assert "signature" not in original
    assert original["schema"] == delegation.SCHEMA_V1
