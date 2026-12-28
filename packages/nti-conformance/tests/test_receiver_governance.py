"""Receiver governance: a bounded HOLD and the instant the policy selected.

The evidence verdict is the verifier's answer about bytes. These tests are about
the *receiver's* record: whether a HOLD is bounded, whether an unbounded one is
refused, whether a passed deadline ages into acceptance, and whether the
recorded evaluation instant is the one the policy selected rather than the
verifier's wall clock.

The gate never re-derives a verdict, so every record here must still carry the
verifier's answer unchanged under `evidence`. Python/TypeScript agreement on
that answer is held by `test_authorization_parity.py`; the last tests re-assert
it for the sealed-evidence vectors so this file cannot pass by reading a
disposition that no longer follows the evidence.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
CASES_DIR = ROOT / "interop" / "uibc-eight"
REVIEW = ROOT / "interop" / "review-2026-12"
CASES = {
    name: case
    for name, case in json.loads((CASES_DIR / "cases.json").read_text(encoding="utf-8")).items()
    if not name.startswith("_")
}


def _load_receiver_policy():
    path = CASES_DIR / "receiver_policy.py"
    spec = importlib.util.spec_from_file_location("nti_receiver_policy", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


receiver_policy = _load_receiver_policy()

NOW = datetime(2026, 12, 27, 0, 0, 0, tzinfo=timezone.utc)
FUTURE = "2026-12-31T00:00:00Z"

VALID_HOLD = {
    "owner": "role:test-trust-desk",
    "condition": "pin the issuer key out of band, then take a new decision",
    "deadline": FUTURE,
}


def gate_policy(hold=VALID_HOLD, evaluation="authority-at-signing") -> dict:
    return {
        "schema": receiver_policy.POLICY_SCHEMA,
        "policy_id": "test-gate",
        "evaluation": {"policy": evaluation},
        "hold": hold,
    }


def run_cli(argv: list[str]) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(argv)
    return code, json.loads(out.getvalue())


def evidence(name: str, *, args: list[str] | None = None, key: Path | None = None) -> tuple[dict, dict]:
    case = CASES[name]
    key = key or CASES_DIR / case["key"]
    argv = [
        "--receipt",
        str(CASES_DIR / case["receipt"]),
        "--public-key",
        str(key),
        "--json",
        *(case.get("args", []) if args is None else args),
    ]
    _, report = run_cli(argv)
    receipt = json.loads((CASES_DIR / case["receipt"]).read_text(encoding="utf-8"))
    return report, receipt


def decide(name: str, *, hold=VALID_HOLD, evaluation="authority-at-signing", args=None,
           decided_at=NOW, explicit_instant=None) -> dict:
    argv = list(CASES[name].get("args", []) if args is None else args)
    if "--policy" not in argv:
        argv += ["--policy", evaluation]
    if explicit_instant is not None and "--evaluate-at" not in argv:
        argv += ["--evaluate-at", explicit_instant]
    report, receipt = evidence(name, args=argv)
    return receiver_policy.decide(
        report,
        receipt,
        policy=gate_policy(hold, evaluation),
        observed_at=decided_at,
        decided_at=decided_at,
        case=name,
        explicit_instant=explicit_instant,
    )


# --- A. a lawful HOLD names owner, condition and deadline -------------------


def test_a_bounded_hold_names_owner_condition_and_deadline():
    record = decide("clean-no-pin")
    # Intact bytes by an author the receiver never named: PASS, but not an
    # admission. The evidence answer is copied, not rewritten.
    assert record["evidence"]["final_verdict"] == "PASS"
    assert record["evidence"]["signer_identity"] == "not_established"
    assert record["disposition"] == receiver_policy.HOLD
    assert record["decision_status"] == receiver_policy.COMPLETE
    assert record["accepted"] is False
    hold = record["hold"]
    assert hold["state"] == receiver_policy.OPEN
    assert hold["owner"] == VALID_HOLD["owner"]
    assert hold["condition"] == VALID_HOLD["condition"]
    assert hold["deadline"] == FUTURE
    assert hold["problems"] == []
    assert record["evaluation"]["instants"]["receiver_acceptance_at"] < FUTURE


# --- B, C, D. a HOLD missing any required field is not a HOLD ---------------


@pytest.mark.parametrize(
    "hold, field",
    [
        ({"condition": "x", "deadline": FUTURE}, "owner"),
        ({"owner": "role:a", "deadline": FUTURE}, "condition"),
        ({"owner": "role:a", "condition": "x"}, "deadline"),
        ({"owner": "   ", "condition": "x", "deadline": FUTURE}, "owner"),
        ({"owner": "role:a", "condition": "  ", "deadline": FUTURE}, "condition"),
    ],
)
def test_a_hold_missing_owner_condition_or_deadline_is_not_evaluable(hold, field):
    record = decide("clean-no-pin", hold=hold)
    assert record["disposition"] == receiver_policy.REFUSE
    assert record["decision_status"] == receiver_policy.NOT_EVALUABLE
    assert record["accepted"] is False
    assert record["hold"]["state"] == receiver_policy.INVALID
    assert any(field in problem for problem in record["hold"]["problems"]), record["hold"]["problems"]
    assert record["hold"]["re_evaluation_required"] is True


@pytest.mark.parametrize(
    "hold",
    [
        {"owner": "role:a", "condition": "x", "deadline": "2026-12-31T00:00:00"},  # no offset
        {"owner": ["role:a"], "condition": "x", "deadline": FUTURE},  # not a string
        {"owner": "role:a", "condition": "x", "deadline_seconds": -1},
        {"owner": "role:a", "condition": "x", "deadline_seconds": 0},
    ],
)
def test_a_hold_with_unreadable_metadata_is_not_evaluable(hold):
    record = decide("clean-no-pin", hold=hold)
    assert record["disposition"] == receiver_policy.REFUSE
    assert record["decision_status"] == receiver_policy.NOT_EVALUABLE
    assert record["hold"]["state"] == receiver_policy.INVALID


def test_no_hold_block_at_all_is_not_a_silent_open_hold():
    record = decide("clean-no-pin", hold=None)
    assert record["disposition"] == receiver_policy.REFUSE
    assert record["decision_status"] == receiver_policy.NOT_EVALUABLE
    assert record["accepted"] is False
    joined = " ".join(record["hold"]["problems"])
    assert "owner" in joined and "condition" in joined and "deadline" in joined


# --- E. an expired hold is not acceptance, and neither is the boundary ------


@pytest.mark.parametrize("deadline", ["2026-12-26T00:00:00Z", "2026-12-27T00:00:00Z"])
def test_an_expired_hold_never_becomes_acceptance(deadline):
    # The second value puts the deadline exactly on the decision instant. The
    # boundary belongs to expiry, as the revocation boundary belongs to failure.
    record = decide(
        "clean-no-pin",
        hold={"owner": "role:a", "condition": "x", "deadline": deadline},
    )
    assert record["evidence"]["final_verdict"] == "PASS"
    assert record["disposition"] == receiver_policy.REFUSE
    assert record["accepted"] is False
    assert record["hold"]["state"] == receiver_policy.EXPIRED
    assert record["hold"]["re_evaluation_required"] is True


# --- F. a HOLD does not change by itself; a new decision does ---------------


def test_a_hold_is_not_converted_until_the_receiver_takes_a_new_decision():
    first = decide("clean-no-pin")
    assert first["disposition"] == receiver_policy.HOLD

    # A later, independent decision under a policy that now pins the key. This
    # is a new record over current evidence; it is not the old hold maturing.
    pinned_key_id = CASES["clean-pinned"]["args"]
    second = decide("clean-no-pin", args=pinned_key_id)
    assert second["evidence"]["signer_identity"] == "established"
    assert second["disposition"] == receiver_policy.ACCEPT
    assert second["accepted"] is True

    assert first["disposition"] == receiver_policy.HOLD
    assert first["accepted"] is False


# --- G. the evaluation instant is the policy's, and is recorded -------------


def test_the_recorded_instant_is_the_policy_selected_one():
    record = decide("clean-pinned")
    evaluation = record["evaluation"]
    assert evaluation["policy"] == "authority-at-signing"
    assert evaluation["instant"] == record["evaluation"]["instants"]["receipt_issued_at"]
    assert evaluation["instant_source"] == "receipt.issued_at"
    assert evaluation["verifier_time_used"] is False
    assert evaluation["instants"]["verifier_processing_at"] is None
    # The receiver's own times are recorded separately and are not the instant.
    assert evaluation["instants"]["receiver_observed_at"] == "2026-12-27T00:00:00Z"
    assert evaluation["instants"]["receiver_acceptance_at"] == "2026-12-27T00:00:00Z"
    assert evaluation["instant"] != evaluation["instants"]["receiver_acceptance_at"]


def test_the_execution_policy_reads_a_different_member_and_says_so():
    record = decide("clean-pinned", evaluation="authority-at-execution")
    evaluation = record["evaluation"]
    assert evaluation["instant"] == "2026-12-26T10:00:00Z"
    assert evaluation["instants"]["receipt_observation_at"] == evaluation["instant"]
    assert evaluation["instant_source"] == "observed_status.recorded_at"
    # The receipt was issued five seconds after the observation it is judged
    # against. Keeping both readings is how a reader sees that.
    assert evaluation["instants"]["receipt_issued_at"] == "2026-12-26T10:00:05Z"


# --- H. a missing policy-selected instant is NOT_EVALUABLE, not "now" -------


def test_a_missing_policy_instant_is_not_replaced_with_wall_clock():
    record = decide("self-declared-pass", evaluation="authority-at-execution")
    assert record["evidence"]["final_verdict"] == "INCONCLUSIVE"
    assert record["evidence"]["reasons"] == ["NOT_EVALUABLE"]
    evaluation = record["evaluation"]
    assert evaluation["instant"] is None
    assert evaluation["instant_source"] == "observed_status.recorded_at"
    assert evaluation["verifier_time_used"] is False
    assert "absent" in evaluation["missing_reason"]
    # A hold is still the receiver's answer, but it is bounded and recorded.
    assert record["disposition"] == receiver_policy.HOLD
    assert record["hold"]["state"] == receiver_policy.OPEN


def test_stale_and_not_evaluable_stay_different_reasons():
    _, report = run_cli(
        [
            "--receipt",
            str(REVIEW / "receipts" / "allow-stale-status.json"),
            "--public-key",
            str(REVIEW / "keys" / "ISSUER.pub"),
            "--json",
        ]
    )
    assert report["reasons"] == ["STALE"]
    assert report["claims"]["instant"] is not None  # the instant was read

    missing = decide("self-declared-pass", evaluation="authority-at-execution")
    assert missing["evidence"]["reasons"] == ["NOT_EVALUABLE"]
    assert missing["evaluation"]["instant"] is None  # the instant was not there


# --- I. the decision is reproducible from its recorded instant -------------


def test_a_recorded_decision_reproduces_from_its_instant_and_time():
    first = decide("clean-pinned", decided_at=NOW)
    instant = first["evaluation"]["instant"]
    assert instant is not None

    # A later reader re-reads the same receipt at the instant the first record
    # used, rather than at the verifier's clock.
    again = decide("clean-pinned", decided_at=NOW, explicit_instant=instant)
    assert again["evidence"]["final_verdict"] == first["evidence"]["final_verdict"]
    assert again["evaluation"]["instant"] == instant
    assert again["disposition"] == first["disposition"]
    assert again["accepted"] is True


def test_the_same_hold_reproduces_and_a_later_clock_expires_it():
    hold = {"owner": "role:a", "condition": "x", "deadline": FUTURE}
    first = decide("clean-no-pin", hold=hold, decided_at=NOW)
    repeat = decide("clean-no-pin", hold=hold, decided_at=NOW)
    assert repeat["disposition"] == first["disposition"] == receiver_policy.HOLD
    assert repeat["hold"]["deadline"] == first["hold"]["deadline"]

    later = decide("clean-no-pin", hold=hold, decided_at=datetime(2027, 1, 1, tzinfo=timezone.utc))
    assert later["disposition"] == receiver_policy.REFUSE
    assert later["hold"]["state"] == receiver_policy.EXPIRED


# --- J. revocation boundaries, independent of reason_code ------------------


def review_record(name: str) -> dict:
    case = json.loads((REVIEW / "cases.json").read_text(encoding="utf-8"))[name]
    _, report = run_cli(
        [
            "--receipt",
            str(REVIEW / case["receipt"]),
            "--public-key",
            str(REVIEW / case["key"]),
            "--json",
        ]
    )
    receipt = json.loads((REVIEW / case["receipt"]).read_text(encoding="utf-8"))
    return receiver_policy.decide(
        report,
        receipt,
        policy=gate_policy(),
        observed_at=NOW,
        decided_at=NOW,
        case=name,
    )


@pytest.mark.parametrize(
    "name, verdict, disposition",
    [
        ("revoked-at-equals-issued", "FAIL", receiver_policy.REFUSE),
        ("revoked-allow-executed", "FAIL", receiver_policy.REFUSE),
        ("revoked-allow-no-label", "FAIL", receiver_policy.REFUSE),
        # A withdrawal after the decision: the authority was live, so the
        # evidence passes, and the gate still does not accept it as its own.
        ("revoked-after-issue", "PASS", receiver_policy.HOLD),
    ],
)
def test_revocation_verdicts_and_gate_dispositions(name, verdict, disposition):
    record = review_record(name)
    assert record["evidence"]["final_verdict"] == verdict
    assert record["disposition"] == disposition
    if verdict == "PASS":
        assert record["accepted"] is False  # PASS is not the receiver's acceptance


def test_the_revocation_timestamp_decides_whatever_the_label_says():
    executed = review_record("revoked-allow-executed")
    unlabelled = review_record("revoked-allow-no-label")
    assert executed["evidence"]["final_verdict"] == unlabelled["evidence"]["final_verdict"] == "FAIL"
    assert executed["disposition"] == unlabelled["disposition"] == receiver_policy.REFUSE
    for name in ("revoked-at-equals-issued", "revoked-allow-executed", "revoked-allow-no-label"):
        receipt = json.loads((REVIEW / "receipts" / f"{name}.json").read_text(encoding="utf-8"))
        status = receipt.get("observed_status") or receipt.get("receiver_observation")
        assert status["revoked_at"] <= receipt["issued_at"]

    live = review_record("revoked-after-issue")
    assert live["evidence"]["final_verdict"] == "PASS"
    receipt = json.loads((REVIEW / "receipts" / "revoked-after-issue.json").read_text(encoding="utf-8"))
    status = receipt.get("observed_status") or receipt.get("receiver_observation")
    assert status["revoked_at"] > receipt["issued_at"]


# --- K and L. the sealed-evidence matrix and the parity vectors -------------


def test_every_sealed_case_keeps_its_evidence_and_any_accept_is_explicit():
    for name, case in CASES.items():
        record = decide(name, args=case.get("args", []))
        assert record["schema"] == receiver_policy.DECISION_SCHEMA
        assert record["evidence"]["final_verdict"] == case["final_verdict"], name
        assert record["disposition"] in receiver_policy.DISPOSITIONS, name
        assert record["accepted"] is (record["disposition"] == receiver_policy.ACCEPT), name
        if record["disposition"] == receiver_policy.HOLD:
            assert record["hold"]["state"] == receiver_policy.OPEN, name
            assert record["hold"]["owner"] and record["hold"]["condition"], name
            assert record["hold"]["deadline"], name


def test_the_gate_reads_the_verdict_the_parity_vectors_pin():
    """The disposition must follow the answer both implementations agree on."""
    for directory in sorted((CASES_DIR / "parity").iterdir()):
        expected = json.loads((directory / "expected.json").read_text(encoding="utf-8"))
        argv = [
            "--receipt",
            str(directory / "receipt.json"),
            "--public-key",
            str(directory / "receipt.pub"),
            "--json",
            *[str(directory / item) if (directory / item).exists() else item
              for item in expected.get("args", [])],
        ]
        _, report = run_cli(argv)
        record = receiver_policy.decide(
            report,
            json.loads((directory / "receipt.json").read_text(encoding="utf-8")),
            policy=gate_policy(),
            observed_at=NOW,
            decided_at=NOW,
            case=directory.name,
        )
        assert record["evidence"]["final_verdict"] == expected["final_verdict"], directory.name
        assert record["evidence"]["reasons"] == expected["reasons"], directory.name


# --- the policy boundary itself -------------------------------------------


def test_a_service_policy_cannot_be_used_as_a_gate_policy():
    with pytest.raises(ValueError):
        receiver_policy.load_policy({"schema": "nti.receiver.policy/1", "policy_id": "x"})


def test_a_gate_policy_with_an_unknown_member_is_rejected():
    with pytest.raises(ValueError):
        receiver_policy.load_policy(
            {"schema": receiver_policy.POLICY_SCHEMA, "policy_id": "x", "hold": VALID_HOLD, "oops": 1}
        )


def test_an_explicit_instant_policy_needs_an_instant():
    with pytest.raises(ValueError):
        receiver_policy.load_policy(
            {
                "schema": receiver_policy.POLICY_SCHEMA,
                "policy_id": "x",
                "evaluation": {"policy": "authority-at-instant"},
                "hold": VALID_HOLD,
            }
        )
