"""Promptness: the interval between accepting a revocation and applying it.

The rule this file tests, in one sentence: a duration exists only when two
authentic signed readings come from one named clock domain and the log committed
them in order, and the bound is the receiver's, not the verifier's.

Around that, the attacks a reviewer should expect:

    the authority moves its own timestamps        nothing changes, because nothing reads them
    a receipt is reused for another withdrawal    the binding refuses it
    two receipts disagree about when it happened  no time is chosen
    the clock domain changes across the pair      no interval is computed
    the application precedes the receipt          contradicted, not "zero seconds"
    the uncertainty straddles the bound           not_established, never a pass

and the invariance the whole feature rests on: a promptness answer never
reorders events and never changes an authorization answer.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from dilithium_py.ml_dsa import ML_DSA_87

from nti_conformance import ordering, revocation_applied, revocation_promptness as promptness
from nti_conformance.canonical import canonical_bytes, key_id
from nti_conformance.verifier_log import LogError, ReplicatedLog

VERIFIER_ID = "org:example:receiver"
LOGICAL_ID = "verifier:example:authz"
DOMAIN = "replica-1/boot-7f3a"


def _verify(alg, key, signature_hex, body):
    if alg != promptness.ALG:
        return False
    try:
        return bool(ML_DSA_87.verify(key, body, bytes.fromhex(signature_hex)))
    except Exception:
        return False


def _digest(document: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


class World:
    """One verifier key, one replicated log, one grant and its withdrawal."""

    def __init__(self, tmp_path: Path):
        public, secret = ML_DSA_87.keygen()
        self.public = public
        self.secret = secret
        self.log = ReplicatedLog.initialise(tmp_path / "log", LOGICAL_ID, ["replica-1", "replica-2", "replica-3"], 2)
        self.membership = self.log.membership
        self.keys = {replica.key_id: replica.public_key for replica in self.log.replicas.values()}
        self.keys[key_id(public)] = public
        self.status = {
            "authorization_id": "authz-1",
            "revoked_at": "2027-05-01T09:30:00Z",
            "reason_code": "revoked",
        }
        self.other_status = dict(self.status, revoked_at="2027-05-01T09:31:00Z")
        self.counter = 0

    # -- records ------------------------------------------------------------
    def _event(self, prefix: str, override: str | None) -> str:
        if override is not None:
            return override
        self.counter += 1
        return f"urn:nti:event:{prefix}-{self.counter}"

    def receipt(self, received_at: str, *, status=None, **kwargs) -> dict:
        document = promptness.build_receipt(
            kwargs.pop("verifier_id", VERIFIER_ID),
            LOGICAL_ID,
            kwargs.pop("replica", "replica-1"),
            received_at,
            status_source="registry:example:authority",
            status_record=status or self.status,
            event_id=self._event("received", kwargs.pop("event_id", None)),
            epoch=kwargs.pop("epoch", self.log.epoch),
            sequence=kwargs.pop("sequence", (self.log.last_position()[1] or 0) + 1),
            clock_domain_id=kwargs.pop("domain", DOMAIN),
            **kwargs,
        )
        return promptness.sign_receipt(document, self.secret, self.public)

    def application(self, applied_at: str, receipt: dict, *, status=None, **kwargs) -> dict:
        document = revocation_applied.build_v3(
            VERIFIER_ID,
            LOGICAL_ID,
            applied_at,
            status_source="registry:example:authority",
            status_record=status or self.status,
            event_id=self._event("applied", kwargs.pop("event_id", None)),
            epoch=kwargs.pop("epoch", self.log.epoch),
            sequence=kwargs.pop("sequence", (self.log.last_position()[1] or 0) + 1),
            receipt_digest=kwargs.pop("receipt_digest", promptness.receipt_digest(receipt)),
            receipt_event_id=kwargs.pop("receipt_event_id", receipt["event"]["id"]),
            clock_domain_id=kwargs.pop("domain", DOMAIN),
            **kwargs,
        )
        return revocation_applied.sign(document, self.secret, self.public)

    def commit(self, document: dict, kind: str, status=None) -> dict:
        return self.log.submit(
            kind=kind,
            event_id=document["event"]["id"],
            record_digest=_digest(document),
            subject_digest=revocation_applied.statement_digest(status or self.status),
        )

    # -- loading ------------------------------------------------------------
    def load_receipt(self, document: dict, **kwargs) -> promptness.Receipt:
        kwargs.pop("require_reference", None)
        return promptness.load_receipt(
            document,
            _verify,
            self.keys,
            public_key=self.public,
            expected_verifier_id=VERIFIER_ID,
            status_record=kwargs.pop("status", self.status),
            **kwargs,
        )

    def load_application(self, document: dict, **kwargs) -> revocation_applied.Application:
        return revocation_applied.load(
            document,
            _verify,
            self.keys,
            public_key=self.public,
            expected_verifier_id=VERIFIER_ID,
            status_record=kwargs.pop("status", self.status),
            require_reference=kwargs.pop("require_reference", True),
        )

    # -- one complete pair --------------------------------------------------
    def pair(
        self,
        received_at: str = "2027-05-01T09:30:00.000Z",
        applied_at: str = "2027-05-01T09:30:05.000Z",
        **kwargs,
    ):
        receipt = self.receipt(received_at, **kwargs)
        receipt_commit = self.commit(receipt, ordering.KIND_REVOCATION_RECEIVED, kwargs.get("status"))
        application = self.application(applied_at, receipt, **kwargs)
        applied_commit = self.commit(application, ordering.KIND_REVOCATION_APPLIED, kwargs.get("status"))
        return receipt, receipt_commit, application, applied_commit

    def evaluate(self, receipt, receipt_commit, application, applied_commit, profile=None, **kwargs):
        return promptness.evaluate(
            self.load_receipt(receipt, **kwargs),
            self.load_application(application, **kwargs),
            profile if profile is not None else promptness.load_profile(promptness.profile_document(30)),
            received_commit=receipt_commit,
            applied_commit=applied_commit,
            membership=self.membership,
            verify=_verify,
            keys=self.keys,
        )


@pytest.fixture()
def world(tmp_path: Path) -> World:
    return World(tmp_path)


# --- the ordinary answers ---------------------------------------------------


def test_a_pair_inside_the_bound_is_within(world: World) -> None:
    answer = world.evaluate(*world.pair())
    assert answer.result == promptness.WITHIN
    assert answer.elapsed_seconds == pytest.approx(5.0)
    assert all(answer.state(name) == promptness.ESTABLISHED for name in promptness.DIMENSIONS)


def test_a_pair_outside_the_bound_is_exceeded(world: World) -> None:
    answer = world.evaluate(*world.pair(applied_at="2027-05-01T09:31:00.000Z"))
    assert answer.result == promptness.EXCEEDED
    assert answer.contradicted == ["application_delay"]
    assert promptness.REASON_EXCEEDED in answer.reasons


def test_exactly_on_the_bound_is_within_only_when_nothing_is_uncertain(world: World) -> None:
    clean = world.evaluate(
        *world.pair(applied_at="2027-05-01T09:30:30.000Z", clock_resolution_ms=0),
    )
    assert clean.result == promptness.WITHIN
    assert clean.elapsed_upper == pytest.approx(30.0)
    # One millisecond of resolution on either reading puts the bound inside the
    # interval, and the answer stops being a claim.
    uncertain = world.evaluate(*world.pair(applied_at="2027-05-01T09:30:30.001Z"))
    assert uncertain.result == promptness.NOT_EVALUABLE
    assert promptness.REASON_UNCERTAIN in uncertain.reasons


def test_the_bound_is_the_receivers_and_a_tighter_one_turns_a_pass_into_a_miss(world: World) -> None:
    pair = world.pair()
    loose = world.evaluate(*pair, profile=promptness.load_profile(promptness.profile_document(30)))
    tight = world.evaluate(*pair, profile=promptness.load_profile(promptness.profile_document(1)))
    assert (loose.result, tight.result) == (promptness.WITHIN, promptness.EXCEEDED)


def test_without_a_profile_no_bound_is_met_and_none_is_missed(world: World) -> None:
    answer = world.evaluate(*world.pair(), profile=promptness.load_profile(None))
    assert answer.result == promptness.BOUND_UNSET
    assert answer.state("application_delay") == promptness.NOT_ESTABLISHED
    assert promptness.REASON_BOUND in answer.reasons
    # `bound_unset` is not a pass and must never be read as one.
    assert answer.result != promptness.WITHIN


# --- the authority's clock is not the measurement ---------------------------


def test_moving_the_authority_timestamp_does_not_move_the_interval(tmp_path: Path) -> None:
    """Two withdrawals, identical verifier behaviour, different authority times.

    The interval is measured from the verifier's two readings. The authority's
    `revoked_at` never enters the subtraction, so changing it changes nothing
    about the measured delay.
    """
    early = World(tmp_path / "early")
    early_answer = early.evaluate(*early.pair())
    late = World(tmp_path / "late")
    late.status["revoked_at"] = "2027-05-01T12:00:00Z"
    late_answer = late.evaluate(*late.pair())
    assert early.status["revoked_at"] != late.status["revoked_at"]
    assert early_answer.elapsed_seconds == late_answer.elapsed_seconds
    assert (early_answer.result, late_answer.result) == (promptness.WITHIN, promptness.WITHIN)


def test_a_receipt_for_another_withdrawal_is_refused_rather_than_remeasured(world: World) -> None:
    receipt = world.receipt("2027-05-01T09:30:00.000Z", status=world.other_status)
    application = world.application("2027-05-01T09:30:05.000Z", receipt)
    answer = world.evaluate(receipt, None, application, None)
    assert answer.result == promptness.NOT_EVALUABLE
    assert answer.state("receipt_authenticity") == promptness.NOT_ESTABLISHED
    assert promptness.REASON_RECEIPT_UNRELIABLE in answer.reasons


def test_the_same_records_are_remeasured_under_a_new_profile_but_never_rewritten(world: World) -> None:
    receipt, receipt_commit, application, applied_commit = world.pair()
    before = json.dumps([receipt, application], sort_keys=True)
    first = world.evaluate(receipt, receipt_commit, application, applied_commit)
    second = world.evaluate(
        receipt, receipt_commit, application, applied_commit, profile=promptness.load_profile(
            promptness.profile_document(1)
        )
    )
    assert first.result == promptness.WITHIN
    assert second.result == promptness.EXCEEDED
    assert json.dumps([receipt, application], sort_keys=True) == before


# --- binding and substitution ----------------------------------------------


def test_an_application_that_cites_another_receipt_is_contradicted(world: World) -> None:
    receipt, receipt_commit, _, _ = world.pair()
    other = world.receipt("2027-05-01T09:40:00.000Z")
    substituted = world.application("2027-05-01T09:40:05.000Z", other)
    answer = world.evaluate(receipt, receipt_commit, substituted, None)
    assert answer.state("event_binding") == promptness.CONTRADICTED
    assert answer.result == promptness.NOT_EVALUABLE
    assert answer.contradicted == ["event_binding"]


def test_a_pair_from_two_withdrawals_is_contradicted(world: World) -> None:
    receipt = world.receipt("2027-05-01T09:30:00.000Z", status=world.other_status)
    application = world.application("2027-05-01T09:30:05.000Z", receipt)
    answer = world.evaluate(receipt, None, application, None, status=None, require_reference=False)
    assert answer.state("event_binding") == promptness.CONTRADICTED
    assert "two withdrawals" in answer.claims["event_binding"].basis


def test_two_receipts_that_disagree_about_the_time_choose_neither(world: World) -> None:
    first = world.receipt("2027-05-01T09:30:00.000Z", event_id="urn:nti:event:received-a")
    second = world.receipt("2027-05-01T09:30:01.000Z", event_id="urn:nti:event:received-b")
    merged = promptness.load_receipts(
        [first, second], _verify, world.keys, public_key=world.public, status_record=world.status
    )
    assert merged.verified is False
    assert promptness.REASON_DUPLICATE in merged.problems
    assert merged.received_at is None


def test_an_application_with_two_applied_times_is_not_given_a_duration(world: World) -> None:
    receipt, receipt_commit, application, _ = world.pair()
    second = world.application(
        "2027-05-01T09:30:09.000Z",
        receipt,
        event_id="urn:nti:event:applied-later",
        sequence=application["event"]["sequence"],
    )
    loaded = revocation_applied.load(
        [application, second],
        _verify,
        world.keys,
        public_key=world.public,
        expected_verifier_id=VERIFIER_ID,
        status_record=world.status,
    )
    assert loaded.verified is True and len(loaded.times) == 2
    answer = promptness.evaluate(
        world.load_receipt(receipt), loaded, promptness.load_profile(promptness.profile_document(30))
    )
    assert answer.state("application_authenticity") == promptness.NOT_ESTABLISHED
    assert promptness.REASON_DUPLICATE in answer.reasons


# --- order, epochs and positions -------------------------------------------


def test_an_application_committed_before_its_receipt_is_contradicted(world: World) -> None:
    position = (world.log.last_position()[1] or 0) + 1
    receipt = world.receipt("2027-05-01T09:30:00.000Z", sequence=position + 1)
    application = world.application("2027-05-01T09:30:05.000Z", receipt, sequence=position)
    applied_commit = world.commit(application, ordering.KIND_REVOCATION_APPLIED)
    receipt_commit = world.commit(receipt, ordering.KIND_REVOCATION_RECEIVED)
    answer = world.evaluate(receipt, receipt_commit, application, applied_commit)
    assert answer.state("event_order") == promptness.CONTRADICTED
    assert "before it was received" in answer.claims["event_order"].basis
    assert answer.state("application_delay") == promptness.NOT_ESTABLISHED
    assert answer.result == promptness.NOT_EVALUABLE


def test_a_pair_split_across_epochs_is_not_ordered(world: World) -> None:
    receipt = world.receipt("2027-05-01T09:30:00.000Z")
    receipt_commit = world.commit(receipt, ordering.KIND_REVOCATION_RECEIVED)
    world.log.checkpoint()
    world.log.advance_epoch(2)
    application = world.application("2027-05-01T09:30:05.000Z", receipt)
    applied_commit = world.commit(application, ordering.KIND_REVOCATION_APPLIED)
    answer = world.evaluate(receipt, receipt_commit, application, applied_commit)
    assert answer.state("event_order") == promptness.NOT_ESTABLISHED
    assert promptness.REASON_ORDER_EPOCH in answer.reasons


def test_an_application_with_no_commit_has_no_order(world: World) -> None:
    receipt, receipt_commit, application, applied_commit = world.pair()
    answer = world.evaluate(receipt, receipt_commit, application, None)
    assert answer.state("event_order") == promptness.NOT_ESTABLISHED
    assert promptness.REASON_ORDER_MISSING in answer.reasons


def test_a_commit_for_another_record_is_not_this_records_position(world: World) -> None:
    receipt, receipt_commit, application, _ = world.pair()
    bound, problem = promptness.bind_commit(
        receipt, ordering.KIND_REVOCATION_RECEIVED, receipt_commit, world.membership, _verify, keys=world.keys
    )
    assert bound is not None and problem is None
    swapped, problem = promptness.bind_commit(
        application, ordering.KIND_REVOCATION_APPLIED, receipt_commit, world.membership, _verify, keys=world.keys
    )
    assert swapped is None and problem is not None


def test_a_commit_below_quorum_is_not_a_position(world: World) -> None:
    _, receipt_commit, _, applied_commit = world.pair()
    short = json.loads(json.dumps(applied_commit))
    short["acks"] = short["acks"][:1]
    bound, problem = promptness.bind_commit(
        {}, ordering.KIND_REVOCATION_APPLIED, short, world.membership, _verify, keys=world.keys
    )
    assert bound is None and problem is not None


def test_the_log_refuses_one_event_id_for_two_different_records(world: World) -> None:
    receipt = world.receipt("2027-05-01T09:30:00.000Z", event_id="urn:nti:event:received-fixed")
    world.commit(receipt, ordering.KIND_REVOCATION_RECEIVED)
    other = world.receipt("2027-05-01T09:31:00.000Z", event_id="urn:nti:event:received-fixed")
    with pytest.raises(LogError):
        world.commit(other, ordering.KIND_REVOCATION_RECEIVED)


# --- clocks ----------------------------------------------------------------


def test_two_replicas_are_two_clocks(world: World) -> None:
    receipt, receipt_commit, _, _ = world.pair()
    application = world.application("2027-05-01T09:30:05.000Z", receipt, domain="replica-2/boot-7f3a")
    applied_commit = world.commit(application, ordering.KIND_REVOCATION_APPLIED)
    answer = world.evaluate(receipt, receipt_commit, application, applied_commit)
    assert answer.state("clock_comparability") == promptness.NOT_ESTABLISHED
    assert answer.elapsed_seconds is None
    assert answer.result == promptness.NOT_EVALUABLE


def test_a_reboot_ends_the_domain(world: World) -> None:
    receipt, receipt_commit, _, _ = world.pair()
    application = world.application("2027-05-01T09:30:05.000Z", receipt, domain="replica-1/boot-9c11")
    applied_commit = world.commit(application, ordering.KIND_REVOCATION_APPLIED)
    answer = world.evaluate(receipt, receipt_commit, application, applied_commit)
    assert answer.state("clock_comparability") == promptness.NOT_ESTABLISHED
    assert answer.result == promptness.NOT_EVALUABLE


def test_a_negative_interval_on_one_monotonic_domain_is_a_contradiction(world: World) -> None:
    receipt, receipt_commit, _, _ = world.pair()
    application = world.application("2027-05-01T09:29:55.000Z", receipt)
    applied_commit = world.commit(application, ordering.KIND_REVOCATION_APPLIED)
    answer = world.evaluate(receipt, receipt_commit, application, applied_commit)
    assert answer.state("application_delay") == promptness.CONTRADICTED
    assert promptness.REASON_NEGATIVE in answer.reasons


def test_an_unknown_clock_source_is_refused(world: World) -> None:
    document = world.receipt("2027-05-01T09:30:00.000Z")
    document["clock"]["source"] = "wall-clock"
    loaded = world.load_receipt(document)
    assert loaded.verified is False
    assert any("clock.source" in problem for problem in loaded.problems)


def test_an_unsigned_receipt_is_not_evidence(world: World) -> None:
    document = world.receipt("2027-05-01T09:30:00.000Z")
    document.pop("signature")
    loaded = world.load_receipt(document)
    assert loaded.verified is False
    assert any("signature is absent" in problem for problem in loaded.problems)


def test_a_receipt_edited_after_signing_is_refused(world: World) -> None:
    document = world.receipt("2027-05-01T09:30:00.000Z")
    document["received_at"] = "2027-05-01T09:00:00.000Z"
    loaded = world.load_receipt(document)
    assert loaded.verified is False
    assert any("does not verify" in problem for problem in loaded.problems)


def test_a_receipt_from_another_verifier_is_not_this_receivers_measurement(world: World) -> None:
    document = world.receipt("2027-05-01T09:30:00.000Z", verifier_id="org:example:other")
    loaded = world.load_receipt(document)
    assert loaded.verified is False
    assert any("another verifier's receipt" in problem for problem in loaded.problems)


# --- the profile -----------------------------------------------------------


def test_a_profile_that_names_an_unknown_member_is_reported_not_ignored() -> None:
    document = promptness.profile_document(30)
    document["maximum_delay_seconds"] = 30
    profile = promptness.load_profile(document)
    assert profile.problems and "unknown members" in profile.problems[0]
    assert profile.maximum_seconds == 30


def test_a_negative_bound_is_refused() -> None:
    profile = promptness.load_profile(promptness.profile_document(-1))
    assert profile.problems and "negative" in profile.problems[0]
    assert profile.maximum_seconds is None


def test_a_null_bound_is_a_bound_of_none_not_of_zero() -> None:
    profile = promptness.load_profile(promptness.profile_document(None))
    assert profile.supplies_bound is False
    assert profile.problems == []


# --- independence from ordering and authorization ---------------------------


def test_promptness_does_not_change_the_ordering_answer(world: World) -> None:
    receipt, receipt_commit, application, applied_commit = world.pair()
    loaded = world.load_application(application)
    loaded.attach_commit(applied_commit, world.membership, _verify, keys=world.keys)
    before = loaded.as_dict()
    world.evaluate(receipt, receipt_commit, application, applied_commit)
    assert loaded.as_dict() == before
    assert loaded.applied_at == loaded.times[0]


def test_a_promptness_report_carries_no_verdict_of_its_own(world: World) -> None:
    document = world.evaluate(*world.pair()).as_dict()
    assert document["schema"] == promptness.REPORT
    for forbidden in ("final_verdict", "authorized_execution", "verdict", "disposition"):
        assert forbidden not in document
    assert document["promptness"] in promptness.RESULTS
    assert any("does not change the authorization answer" in note for note in document["notes"])


def test_the_receipt_kind_is_committable(world: World) -> None:
    assert ordering.KIND_REVOCATION_RECEIVED in ordering.KINDS
    document = world.receipt("2027-05-01T09:30:00.000Z")
    commit = world.commit(document, ordering.KIND_REVOCATION_RECEIVED)
    assert commit["entry"]["kind"] == ordering.KIND_REVOCATION_RECEIVED


def test_two_withdrawals_in_one_log_are_measured_separately(world: World) -> None:
    first = world.pair()
    second_receipt = world.receipt("2027-05-01T09:40:00.000Z", status=world.other_status)
    second_receipt_commit = world.commit(
        second_receipt, ordering.KIND_REVOCATION_RECEIVED, world.other_status
    )
    second_application = world.application(
        "2027-05-01T09:41:00.000Z", second_receipt, status=world.other_status
    )
    second_applied_commit = world.commit(
        second_application, ordering.KIND_REVOCATION_APPLIED, world.other_status
    )
    inside = world.evaluate(*first)
    outside = world.evaluate(
        second_receipt,
        second_receipt_commit,
        second_application,
        second_applied_commit,
        status=world.other_status,
    )
    assert inside.result == promptness.WITHIN
    assert outside.result == promptness.EXCEEDED
    assert inside.elapsed_seconds == pytest.approx(5.0)
    assert outside.elapsed_seconds == pytest.approx(60.0)


def test_uncertainty_is_the_sum_of_both_readings(world: World) -> None:
    answer = world.evaluate(
        *world.pair(clock_uncertainty_ms=250, clock_resolution_ms=1)
    )
    assert answer.elapsed_seconds == pytest.approx(5.0)
    # 250 ms on each reading plus 1 ms of resolution on each: the interval is
    # 5 s +/- 0.502 s, so its width is twice the half-width.
    assert answer.elapsed_upper - answer.elapsed_seconds == pytest.approx(0.502)
    assert answer.elapsed_upper - answer.elapsed_lower == pytest.approx(1.004)


def test_a_legacy_application_cannot_supply_a_duration(world: World) -> None:
    receipt = world.receipt("2027-05-01T09:30:00.000Z")
    receipt_commit = world.commit(receipt, ordering.KIND_REVOCATION_RECEIVED)
    legacy = revocation_applied.build_v2(
        VERIFIER_ID,
        LOGICAL_ID,
        "2027-05-01T09:30:05.000Z",
        status_source="registry:example:authority",
        status_record=world.status,
        event_id="urn:nti:event:applied-legacy",
        epoch=1,
        sequence=(world.log.last_position()[1] or 0) + 1,
    )
    legacy = revocation_applied.sign(legacy, world.secret, world.public)
    applied_commit = world.commit(legacy, ordering.KIND_REVOCATION_APPLIED)
    answer = world.evaluate(receipt, receipt_commit, legacy, applied_commit)
    assert answer.state("event_binding") == promptness.NOT_ESTABLISHED
    assert answer.state("clock_comparability") == promptness.NOT_ESTABLISHED
    assert promptness.REASON_LEGACY_APPLICATION in answer.reasons
    assert answer.result == promptness.NOT_EVALUABLE


# --- handing the answer to a receiver ---------------------------------------


def test_every_unmet_dimension_becomes_a_machine_checkable_condition(world: World) -> None:
    from nti_conformance import reliance

    answer = world.evaluate(*world.pair(), profile=promptness.load_profile(None))
    offered = promptness.conditions(answer)
    assert [item["dimension"] for item in offered] == ["application_delay"]
    report = answer.as_dict()
    check = {key: offered[0][key] for key in ("kind", "dimension", "state")}
    # A receiver's own policy evaluator reads it, and reads it against the
    # promptness report, not against the evidence verdict.
    assert reliance.evaluate_condition(check, {}, promptness=report)["satisfied"] is False
    satisfied = reliance.evaluate_condition(check, {}, promptness=answer.as_dict() | {
        "dimensions": answer.as_dict()["dimensions"] | {
            "application_delay": {"state": "established", "basis": "", "evidence": []}
        }
    })
    assert satisfied["satisfied"] is True


def test_a_condition_without_a_promptness_report_is_not_satisfied(world: World) -> None:
    from nti_conformance import reliance

    check = {"kind": "promptness-dimension", "dimension": "application_delay", "state": "established"}
    answer = reliance.evaluate_condition(check, {})
    assert answer["satisfied"] is None
    assert "not a satisfied condition" in answer["basis"]


def test_a_reliance_hold_can_name_a_promptness_condition(world: World) -> None:
    from nti_conformance import reliance

    suggestion = promptness.hold_suggestion(
        world.evaluate(*world.pair(), profile=promptness.load_profile(None)),
        owner="risk@example.org",
        deadline_seconds=3600,
    )
    fields, problems = reliance.validate_hold(suggestion, reliance.parse_instant("2027-05-01T12:00:00Z"))
    assert problems == []
    assert fields["condition_kind"] == "promptness-dimension"
    assert fields["condition_check"]["dimension"] == "application_delay"


def test_a_contradicted_dimension_is_a_finding_not_a_gap(world: World) -> None:
    answer = world.evaluate(*world.pair(applied_at="2027-05-01T09:31:00.000Z"))
    offered = promptness.conditions(answer)
    assert offered[0]["dimension"] == "application_delay"
    assert offered[0]["state"] == promptness.CONTRADICTED
    assert "contradicted" in promptness.hold_suggestion(answer, "risk@example.org", 3600)["condition"]
