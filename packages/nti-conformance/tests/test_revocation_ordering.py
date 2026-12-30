"""The three revocation cases, and the clock that must not decide them.

The scenarios are the ones Larry, Xinghua, Minik and Alan asked for:

    A  revocation committed before the decision   -> contradicted (FAIL)
    B  decision committed before the revocation   -> established  (PASS)
    C  no committed ordering evidence             -> not_established, never a guess

and around them, the invariance property: changing what the *authority* says
about time changes nothing, because nothing here reads it to decide an order.
"""

from __future__ import annotations

import hashlib
import json
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest
from dilithium_py.ml_dsa import ML_DSA_87

from nti_conformance import ordering, revocation_applied
from nti_conformance.canonical import canonical_bytes, key_id
from nti_conformance.verifier_log import ReplicatedLog

VERIFIER_ID = "org:example:receiver"
LOGICAL_ID = "verifier:example:authz"
INSTANT = "2027-05-01T09:59:30Z"
REVOKED_AT = "2027-05-01T09:30:00Z"


def _verify(alg, key, signature_hex, body):
    if alg != ordering.ALG:
        return False
    try:
        return bool(ML_DSA_87.verify(key, body, bytes.fromhex(signature_hex)))
    except Exception:
        return False


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _digest(document: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


class World:
    """A verifier key, a replica set, and one receipt to talk about."""

    def __init__(self, tmp_path: Path, replicas: int = 3, required: int = 2):
        self.tmp_path = tmp_path
        public, secret = ML_DSA_87.keygen()
        self.verifier_public = public
        self.key_path = tmp_path / "verifier.key"
        self.key_path.write_text(secret.hex(), encoding="utf-8")
        self.key_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        self.log = ReplicatedLog.initialise(
            tmp_path / "log", LOGICAL_ID, [f"replica-{i}" for i in range(1, replicas + 1)], required
        )
        self.membership = self.log.membership
        self.keys = {replica.key_id: replica.public_key for replica in self.log.replicas.values()}
        self.keys[key_id(public)] = public
        self.receipt = {"schema": "nti.receipt.pq/6", "receipt_id": "receipt-1", "action": {"actor": "a"}}
        self.status = {
            "authorization_id": "authz-1",
            "revoked_at": REVOKED_AT,
            "reason_code": "revoked",
        }

    def record(self, *, applied_at: str = INSTANT, sequence: int | None = None, event_id: str | None = None):
        sequence = sequence or 1
        document = revocation_applied.build_v2(
            VERIFIER_ID,
            LOGICAL_ID,
            applied_at,
            status_source="registry:example:authority",
            status_record=self.status,
            event_id=event_id or f"urn:nti:event:applied-{sequence}",
            epoch=1,
            sequence=sequence,
        )
        return revocation_applied.sign_file(document, self.key_path)

    def load(self, document: dict) -> revocation_applied.Application:
        return revocation_applied.load(
            document,
            _verify,
            self.keys,
            public_key=self.verifier_public,
            expected_verifier_id=VERIFIER_ID,
            status_record=self.status,
            require_reference=True,
        )

    def commit_record(self, document: dict) -> dict:
        return self.log.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id=document["event"]["id"],
            record_digest=_digest(document),
            subject_digest=revocation_applied.statement_digest(self.status),
        )

    def commit_decision(self) -> dict:
        return self.log.submit(
            kind=ordering.KIND_AUTHORIZATION_DECISION,
            event_id="urn:nti:event:decision",
            record_digest=_digest(self.receipt),
            subject_digest=revocation_applied.statement_digest(self.status),
        )


@pytest.fixture()
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def test_v2_record_carries_no_authority_timestamp(world: World):
    document = world.record()
    assert "revoked_at" not in document["revocation"]
    loaded = world.load(document)
    assert loaded.verified, loaded.why
    assert loaded.schema == revocation_applied.SCHEMA_V2
    assert loaded.sequence == 1
    assert loaded.logical_verifier_id == LOGICAL_ID


def test_v2_record_that_sneaks_revoked_at_back_in_is_refused(world: World):
    unsigned = revocation_applied.build_v2(
        VERIFIER_ID,
        LOGICAL_ID,
        INSTANT,
        status_source="registry:example:authority",
        status_record=world.status,
        event_id="urn:nti:event:sneaky",
        epoch=1,
        sequence=1,
    )
    unsigned["revocation"]["revoked_at"] = REVOKED_AT
    loaded = world.load(revocation_applied.sign_file(unsigned, world.key_path))
    assert not loaded.verified
    assert "unknown members" in loaded.why


def test_case_a_revocation_before_the_decision_is_contradicted(world: World):
    document = world.record(sequence=1)
    application = world.load(document)
    application.attach_commit(world.commit_record(document), world.membership, _verify, keys=world.keys)
    assert application.commit_ok, application.commit_why
    decision = world.commit_decision()
    state, basis, evidence, reason, order = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        decision_commit=decision,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
    )
    assert state == revocation_applied.CONTRADICTED
    assert reason is None
    assert order == revocation_applied.APPLIED_BEFORE
    assert any(item.startswith("position_order=ordered_before") for item in evidence)


def test_case_b_a_later_revocation_does_not_retract_the_decision(world: World):
    decision = world.commit_decision()
    document = world.record(sequence=2, event_id="urn:nti:event:applied-later")
    application = world.load(document)
    application.attach_commit(world.commit_record(document), world.membership, _verify, keys=world.keys)
    state, basis, evidence, reason, order = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        decision_commit=decision,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
    )
    assert state == revocation_applied.ESTABLISHED
    assert order == revocation_applied.APPLIED_AFTER


def test_case_c_without_a_commit_the_answer_is_not_evaluable(world: World):
    document = world.record()
    application = world.load(document)
    decision = world.commit_decision()
    state, basis, evidence, reason, order = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        decision_commit=decision,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
    )
    assert state == revocation_applied.NOT_ESTABLISHED
    assert reason == revocation_applied.REASON_COMMIT_MISSING
    assert "unbacked" in basis


def test_a_commit_for_another_position_is_refused(world: World):
    first = world.record(sequence=1)
    second = world.record(sequence=2, event_id="urn:nti:event:applied-2")
    world.commit_record(first)
    commit_for_second = world.commit_record(second)
    application = world.load(first)
    application.attach_commit(commit_for_second, world.membership, _verify, keys=world.keys)
    assert application.commit_ok is False
    assert "committed event is" in application.commit_why


def test_a_commit_for_another_record_is_refused(world: World):
    first = world.record(sequence=1)
    commit = world.commit_record(first)
    edited = world.record(sequence=1, applied_at="2027-05-01T10:30:00Z")
    application = world.load(edited)
    application.attach_commit(commit, world.membership, _verify, keys=world.keys)
    assert application.commit_ok is False
    assert "hashes to" in application.commit_why


def test_a_commit_that_lost_its_quorum_is_refused(world: World):
    document = world.record()
    commit = world.commit_record(document)
    commit["acks"] = commit["acks"][:1]
    application = world.load(document)
    application.attach_commit(commit, world.membership, _verify, keys=world.keys)
    assert application.commit_ok is False


def test_require_position_rejects_evidence_without_one(world: World):
    legacy = revocation_applied.build(
        VERIFIER_ID,
        INSTANT,
        status_source="registry:example:authority",
        status_record=world.status,
    )
    application = world.load(revocation_applied.sign_file(legacy, world.key_path))
    assert application.verified
    state, basis, evidence, reason, order = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        require_position=True,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
    )
    assert state == revocation_applied.NOT_ESTABLISHED
    assert reason == revocation_applied.REASON_COMMIT_MISSING


def test_time_and_position_disagreeing_is_reported_not_resolved(world: World):
    document = world.record(applied_at="2027-05-01T10:30:00Z")  # the clock says later
    application = world.load(document)
    application.attach_commit(world.commit_record(document), world.membership, _verify, keys=world.keys)
    decision = world.commit_decision()
    state, basis, evidence, reason, order = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        decision_commit=decision,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
    )
    assert state == revocation_applied.NOT_ESTABLISHED
    assert reason == revocation_applied.REASON_TIME_POSITION_CONFLICT


def test_authority_timestamps_never_move_the_answer(world: World):
    """Same verifier evidence, six different authority clocks, one answer.

    This is the property Xinghua asked to see demonstrated: the authority's claim
    about when the grant ended is not an input to the ordering question.
    """
    document = world.record()
    application = world.load(document)
    application.attach_commit(world.commit_record(document), world.membership, _verify, keys=world.keys)
    decision = world.commit_decision()
    results = set()
    for claim in (REVOKED_AT, "2027-05-01T09:00:00Z", "2027-05-01T23:59:59Z", "2027-05-01T10:30:00Z"):
        state, _, _, reason, order = revocation_applied.conclude(
            _instant(claim) if isinstance(claim, str) and claim.count(":") == 2 else None,
            _instant(INSTANT),
            application,
            "signed authority-state snapshot",
            decision_commit=decision,
            membership=world.membership,
            verify=_verify,
            keys=world.keys,
        )
        results.add((state, reason, order))
    assert results == {(revocation_applied.CONTRADICTED, None, revocation_applied.APPLIED_BEFORE)}


def test_no_verifier_evidence_means_no_answer_whatever_the_authority_says(world: World):
    """The removed fallback, as a regression test.

    Before this change, a revocation the authority placed *after* the instant
    made the dimension `established` -- the grant was called live on the
    authority's word alone. Now every authority clock lands in the same place:
    not established, because this verifier has said nothing.
    """
    answers = set()
    for claim in (REVOKED_AT, "2027-05-01T08:00:00Z", "2027-05-01T10:30:00Z"):
        state, basis, evidence, reason, order = revocation_applied.conclude(
            _instant(claim) if claim.count(":") == 2 else None,
            _instant(INSTANT),
            None,
            "signed authority-state snapshot",
        )
        answers.add((state, reason, order))
    assert answers == {
        (
            revocation_applied.NOT_ESTABLISHED,
            revocation_applied.REASON_MISSING,
            revocation_applied.ORDER_ABSENT,
        )
    }
    # A statement that records no revocation at all is a different question with
    # a different answer: nothing was withdrawn.
    assert revocation_applied.conclude(
        None, _instant(INSTANT), None, "signed authority-state snapshot"
    )[0] == revocation_applied.ESTABLISHED


def test_signed_verifier_clock_still_orders_evidence_without_positions(world: World):
    """The /1 model survives for evidence that predates positions."""
    document = world.record(applied_at="2027-05-01T10:30:00Z")
    application = world.load(document)
    state, _, _, reason, order = revocation_applied.conclude(
        _instant(REVOKED_AT), _instant(INSTANT), application, "signed authority-state snapshot"
    )
    assert (state, order) == (revocation_applied.ESTABLISHED, revocation_applied.APPLIED_AFTER)


def test_equal_timestamps_resolve_by_position(world: World, tmp_path: Path):
    """Two logs, the same declared time, opposite answers: only position differs."""
    (tmp_path / "second").mkdir()
    later_world = World(tmp_path / "second")

    def answer(target: World, application_first: bool):
        decision = None if application_first else target.commit_decision()
        document = target.record(applied_at=INSTANT, sequence=1 if application_first else 2)
        application = target.load(document)
        application.attach_commit(
            target.commit_record(document), target.membership, _verify, keys=target.keys
        )
        if decision is None:
            decision = target.commit_decision()
        return revocation_applied.conclude(
            _instant(REVOKED_AT),
            _instant(INSTANT),
            application,
            "signed authority-state snapshot",
            decision_commit=decision,
            membership=target.membership,
            verify=_verify,
            keys=target.keys,
        )[0]

    assert answer(world, application_first=True) == revocation_applied.CONTRADICTED
    assert answer(later_world, application_first=False) == revocation_applied.ESTABLISHED


def test_decision_commit_must_name_this_receipt(world: World):
    commit = world.commit_decision()
    bound, problem = revocation_applied.bind_decision(
        commit, {"schema": "nti.receipt.pq/6", "receipt_id": "another"}, world.membership, _verify, keys=world.keys
    )
    assert bound is None
    assert "another decision" in problem
    bound, problem = revocation_applied.bind_decision(
        commit, world.receipt, world.membership, _verify, keys=world.keys
    )
    assert bound is commit and problem is None


def test_a_checkpoint_anchors_both_commits(world: World):
    document = world.record()
    application = world.load(document)
    commit = world.commit_record(document)
    decision = world.commit_decision()
    checkpoint = world.log.checkpoint()
    commit["anchor"] = world.log.inclusion_anchor(1, checkpoint)
    decision["anchor"] = world.log.inclusion_anchor(2, checkpoint)
    application.attach_commit(commit, world.membership, _verify, keys=world.keys)
    state, _, evidence, _, _ = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        decision_commit=decision,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
        checkpoint=checkpoint,
    )
    assert state == revocation_applied.CONTRADICTED

    commit["anchor"]["path"] = ["0" * 64]
    application.attach_commit(commit, world.membership, _verify, keys=world.keys)
    state, basis, _, reason, _ = revocation_applied.conclude(
        _instant(REVOKED_AT),
        _instant(INSTANT),
        application,
        "signed authority-state snapshot",
        decision_commit=decision,
        membership=world.membership,
        verify=_verify,
        keys=world.keys,
        checkpoint=checkpoint,
    )
    assert state == revocation_applied.NOT_ESTABLISHED
    assert reason == revocation_applied.REASON_COMMIT_INVALID
