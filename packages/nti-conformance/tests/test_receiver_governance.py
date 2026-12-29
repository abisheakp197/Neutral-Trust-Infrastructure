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
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from nti_conformance import cli
from nti_conformance import reliance as receiver_policy
from nti_conformance import status_evidence

ROOT = Path(__file__).resolve().parents[3]
CASES_DIR = ROOT / "interop" / "uibc-eight"
REVIEW = ROOT / "interop" / "review-2026-12"
CASES = {
    name: case
    for name, case in json.loads((CASES_DIR / "cases.json").read_text(encoding="utf-8")).items()
    if not name.startswith("_")
}

NOW = datetime(2026, 12, 27, 0, 0, 0, tzinfo=timezone.utc)
FUTURE = "2026-12-31T00:00:00Z"

VALID_HOLD = {
    "owner": "role:test-trust-desk",
    "condition": "pin the issuer key out of band, then take a new decision",
    "deadline": FUTURE,
}


def gate_policy(hold=VALID_HOLD, evaluation="authority-at-signing", *,
                receiver_id=None, extensions=None) -> dict:
    policy = {
        "schema": receiver_policy.POLICY_SCHEMA,
        "policy_id": "test-gate",
        "domain": "org-to-org",
        "evaluation": {"policy": evaluation},
        "hold": hold,
    }
    if receiver_id is not None:
        policy["receiver_id"] = receiver_id
    if extensions is not None:
        policy["extensions"] = extensions
    return policy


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
    # A hold is still the receiver's answer, but it is bounded and recorded,
    # and the decision is not complete because its instant is missing.
    assert record["disposition"] == receiver_policy.HOLD
    assert record["decision_status"] == receiver_policy.NOT_EVALUABLE
    assert record["hold"]["state"] == receiver_policy.OPEN


def test_an_accept_without_a_policy_instant_is_downgraded_to_a_bounded_hold():
    report = {
        "final_verdict": "PASS",
        "claims": {"dimensions": {"signer_identity": {"state": "established"}}},
    }
    record = receiver_policy.decide(
        report,
        {},
        policy=gate_policy(),
        observed_at=NOW,
        decided_at=NOW,
    )
    assert record["evidence"]["final_verdict"] == "PASS"
    assert record["decision_status"] == receiver_policy.NOT_EVALUABLE
    assert record["disposition"] == receiver_policy.HOLD
    assert record["accepted"] is False
    assert record["hold"]["state"] == receiver_policy.OPEN
    assert record["evaluation"]["instant"] is None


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


def test_every_sealed_case_keeps_its_expected_disposition():
    expected = {
        "attacker-no-pin": receiver_policy.REFUSE,
        "attacker-pinned": receiver_policy.REFUSE,
        "clean-no-pin": receiver_policy.HOLD,
        "clean-pinned": receiver_policy.ACCEPT,
        "edited-after-sealing": receiver_policy.REFUSE,
        "evidence-removed-declared": receiver_policy.HOLD,
        "self-declared-pass": receiver_policy.HOLD,
        "unsigned": receiver_policy.HOLD,
        "deny-sealed-zero-arrivals": receiver_policy.ACCEPT,
        "deny-with-arrival": receiver_policy.REFUSE,
    }
    rows = _gate_rows(["--decided-at", DECIDED, "--json"])
    assert {name: row["disposition"] for name, row in rows.items()} == expected
    for row in rows.values():
        assert row["accepted"] is (row["disposition"] == receiver_policy.ACCEPT), row["case"]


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


def _nti_domain():
    """Import the service from the source tree, not from an installed wheel."""
    added = [ROOT / "packages" / "nti-three-domain", ROOT / "integrations" / "agentic-datacenter"]
    for path in added:
        sys.path.insert(0, str(path))
    try:
        from nti_domain import trust
        from nti_domain.service import Receiver
    finally:
        del sys.path[: len(added)]
    return trust, Receiver


def test_one_policy_schema_is_shared_by_gate_and_service(tmp_path):
    service_policy = {
        "schema": receiver_policy.POLICY_SCHEMA,
        "policy_id": "org:beta:service:2026-12",
        "domain": "org-to-org",
        "trust_store": json.loads((CASES_DIR / "trust-store.json").read_text(encoding="utf-8")),
        "replay_policy": "reject",
        "evaluation": {"policy": "authority-at-signing"},
        "hold": VALID_HOLD,
    }
    assert receiver_policy.policy_document(service_policy)["policy_id"] == service_policy["policy_id"]

    _, Receiver = _nti_domain()
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(service_policy), encoding="utf-8")
    receiver = Receiver.load(path)
    assert receiver.evaluation == {"policy": "authority-at-signing"}
    assert receiver.hold == VALID_HOLD
    assert receiver.reliance_policy()["schema"] == receiver_policy.POLICY_SCHEMA
    assert receiver.reliance_policy()["trust_store"] == service_policy["trust_store"]


def test_a_foreign_policy_schema_is_rejected():
    with pytest.raises(ValueError):
        receiver_policy.policy_document({"schema": "nti.receiver.gate-policy/1", "policy_id": "x"})


def test_a_gate_policy_with_an_unknown_member_is_rejected():
    with pytest.raises(ValueError):
        receiver_policy.policy_document(
            {"schema": receiver_policy.POLICY_SCHEMA, "policy_id": "x", "hold": VALID_HOLD, "oops": 1}
        )


def test_an_explicit_instant_policy_needs_an_instant():
    with pytest.raises(ValueError):
        receiver_policy.policy_document(
            {
                "schema": receiver_policy.POLICY_SCHEMA,
                "policy_id": "x",
                "evaluation": {"policy": "authority-at-instant"},
                "hold": VALID_HOLD,
            }
        )


# --- the receiver's accepted issuers, not one pinned key -------------------


def _load_gate():
    path = CASES_DIR / "receiver.py"
    spec = importlib.util.spec_from_file_location("nti_receiver_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _store() -> dict:
    return json.loads((CASES_DIR / "trust-store.json").read_text(encoding="utf-8"))


def _trust_mod():
    trust, _ = _nti_domain()
    return trust


def _receipt(name: str) -> dict:
    return json.loads((CASES_DIR / CASES[name]["receipt"]).read_text(encoding="utf-8"))


def _gate_rows(argv: list[str]) -> dict[str, dict]:
    gate = _load_gate()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = gate.main(argv)
    assert code == 0
    return {row["case"]: row for row in json.loads(out.getvalue())["rows"]}


DECIDED = "2026-12-27T00:00:00Z"


def test_trust_store_accepts_the_issuer_and_names_it():
    block = _load_gate().trust_block(_trust_mod(), _store(), _receipt("clean-no-pin"))
    assert block["accepted"] is True
    assert block["issuer_id"] == "org:example-lab"
    assert block["key_id"] == CASES["clean-pinned"]["args"][1]
    assert block["reason"] == "trusted"


def test_trust_store_refuses_a_key_it_does_not_accept():
    block = _load_gate().trust_block(_trust_mod(), _store(), _receipt("attacker-no-pin"))
    assert block["accepted"] is False
    assert block["reason"] == "key_not_registered_for_issuer"


def test_trust_store_refuses_a_key_revoked_before_the_receipt():
    store = _store()
    store["issuers"][0]["keys"][0]["status"] = "revoked"
    store["issuers"][0]["keys"][0]["revoked_at"] = "2026-12-26T09:00:00Z"
    block = _load_gate().trust_block(_trust_mod(), store, _receipt("clean-no-pin"))
    assert block["accepted"] is False
    assert block["reason"] == "key_revoked_before_issue"


def test_trust_store_refuses_a_key_two_issuers_claim():
    store = _store()
    second = json.loads(json.dumps(store["issuers"][0]))
    second["issuer_id"] = "org:other"
    store["issuers"].append(second)
    block = _load_gate().trust_block(_trust_mod(), store, _receipt("clean-no-pin"))
    assert block["accepted"] is False
    assert block["reason"] == "key_registered_to_multiple_issuers"


def test_trust_store_turns_an_unpinned_pass_into_acceptance_only():
    rows = _gate_rows(
        ["--trust-store", str(CASES_DIR / "trust-store.json"), "--decided-at", DECIDED, "--json"]
    )
    clean = rows["clean-no-pin"]
    assert clean["evidence"]["signer_identity"] == "established"
    assert clean["disposition"] == receiver_policy.ACCEPT

    attacker = rows["attacker-no-pin"]
    assert attacker["trust"]["accepted"] is False
    assert attacker["disposition"] == receiver_policy.REFUSE

    unsigned = rows["unsigned"]
    assert unsigned["trust"]["accepted"] is None
    assert unsigned["trust"]["reason"] == "no_signing_key_presented"
    assert unsigned["disposition"] == receiver_policy.HOLD


def test_a_revoked_key_refuses_a_valid_signature(tmp_path):
    store = _store()
    store["issuers"][0]["keys"][0]["status"] = "revoked"
    store["issuers"][0]["keys"][0]["revoked_at"] = "2026-12-26T09:00:00Z"
    path = tmp_path / "revoked-store.json"
    path.write_text(json.dumps(store), encoding="utf-8")
    rows = _gate_rows(
        ["--trust-store", str(path), "--case", "clean-no-pin", "--decided-at", DECIDED, "--json"]
    )
    row = rows["clean-no-pin"]
    # The bytes are intact, so the evidence answer is still PASS. The receiver
    # refuses because the key was withdrawn before the receipt was dated.
    assert row["evidence"]["final_verdict"] == "PASS"
    assert row["trust"]["accepted"] is False
    assert row["disposition"] == receiver_policy.REFUSE
    assert row["reliance"]["reason"] == "key_revoked_before_issue"


# --- a decision the receiver can show to someone else ----------------------


def test_a_signed_decision_verifies_and_a_tampered_one_does_not(tmp_path):
    from dilithium_py.ml_dsa import ML_DSA_87

    public, secret = ML_DSA_87.keygen()
    key_path = tmp_path / "receiver.sk"
    key_path.write_text(secret.hex() + "\n", encoding="utf-8")
    os.chmod(key_path, 0o600)
    record_path = tmp_path / "decision.json"

    _gate_rows(
        [
            "--case",
            "clean-pinned",
            "--decided-at",
            DECIDED,
            "--sign-key",
            str(key_path),
            "--record",
            str(record_path),
            "--json",
        ]
    )
    record = json.loads(record_path.read_text(encoding="utf-8"))["rows"][0]
    assert record["attestation"]["alg"] == "ML-DSA-87"
    assert record["attestation"]["key_id"] == receiver_policy.key_id(public)
    assert receiver_policy.verify_attestation(record, public) is True

    tampered = json.loads(json.dumps(record))
    tampered["disposition"] = receiver_policy.REFUSE
    assert receiver_policy.verify_attestation(tampered, public) is False

    truncated = json.loads(json.dumps(record))
    truncated["attestation"]["value"] = truncated["attestation"]["value"][:64]
    assert receiver_policy.verify_attestation(truncated, public) is False

    other_public, _ = ML_DSA_87.keygen()
    assert receiver_policy.verify_attestation(record, other_public) is False


def test_a_group_readable_signing_key_is_refused(tmp_path):
    from dilithium_py.ml_dsa import ML_DSA_87

    _, secret = ML_DSA_87.keygen()
    key_path = tmp_path / "loose.sk"
    key_path.write_text(secret.hex(), encoding="utf-8")
    os.chmod(key_path, 0o644)
    with pytest.raises(ValueError):
        receiver_policy.sign_record({"schema": receiver_policy.DECISION_SCHEMA}, key_path)


# --- reproducibility is enforced, not advised ------------------------------


def test_decided_at_is_required():
    with pytest.raises(SystemExit) as raised:
        _load_gate().main(["--json"])
    assert raised.value.code == 2


# --- a dimension failure is visible without a reason string ----------------


def test_a_dimension_failure_is_visible_even_when_reasons_is_empty():
    record = review_record("revoked-at-equals-issued")
    assert record["evidence"]["final_verdict"] == "FAIL"
    assert record["evidence"]["reasons"] == []
    # The receipt contradicts itself: it decides Allow and records the
    # withdrawal at its own issued_at. That is a failure the receipt's own bytes
    # establish, with no receiver clock involved.
    assert record["evidence"]["dimensions"]["authorization_decision"] == "contradicted"
    assert "authorization_decision" in record["evidence"]["contradicted_dimensions"]
    # Whether this receiver had applied that withdrawal when it answered is a
    # different question, and the receipt's own status does not answer it.
    assert record["evidence"]["dimensions"]["evaluation_time_validity"] == "not_established"
    assert record["disposition"] == receiver_policy.REFUSE


def test_the_example_policy_is_the_shared_schema():
    document = json.loads((CASES_DIR / "receiver-policy.example.json").read_text(encoding="utf-8"))
    assert receiver_policy.policy_document(document)["schema"] == receiver_policy.POLICY_SCHEMA


def test_a_policy_can_embed_its_trust_store(tmp_path):
    policy = gate_policy()
    policy["trust_store"] = _store()
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    rows = _gate_rows(
        ["--policy", str(path), "--case", "clean-no-pin", "--decided-at", DECIDED, "--json"]
    )
    assert rows["clean-no-pin"]["trust"]["accepted"] is True
    assert rows["clean-no-pin"]["disposition"] == receiver_policy.ACCEPT


# --- 1A. conditions: descriptive and machine-checkable ----------------------


def test_a_descriptive_condition_is_marked_descriptive():
    record = decide("clean-no-pin")
    hold = record["hold"]
    assert hold["condition_kind"] == receiver_policy.CONDITION_DESCRIPTIVE
    assert hold["condition_check"]["satisfied"] is None
    assert hold["re_evaluation_required"] is False


def test_a_true_machine_condition_does_not_turn_hold_into_acceptance():
    hold = {
        "owner": "role:a",
        "condition": "the stale reason must be gone",
        "condition_check": {
            "kind": receiver_policy.CONDITION_EVIDENCE_REASON_ABSENT,
            "reason": "STALE",
        },
        "deadline": FUTURE,
    }
    # `unsigned` is INCONCLUSIVE with reason NOT_EVALUABLE, so the predicate is
    # true: the condition that justified the HOLD is satisfied. The evidence is
    # still not acceptable, so this is still a HOLD, not an acceptance.
    record = decide("unsigned", hold=hold)
    assert record["evidence"]["final_verdict"] == "INCONCLUSIVE"
    assert record["disposition"] == receiver_policy.HOLD
    assert record["accepted"] is False
    assert record["hold"]["condition_check"]["satisfied"] is True
    assert record["hold"]["re_evaluation_required"] is True


def test_a_false_machine_condition_leaves_the_hold_open_without_acceptance():
    hold = {
        "owner": "role:a",
        "condition": "the NOT_EVALUABLE reason must be gone",
        "condition_check": {
            "kind": receiver_policy.CONDITION_EVIDENCE_REASON_ABSENT,
            "reason": "NOT_EVALUABLE",
        },
        "deadline": FUTURE,
    }
    record = decide("unsigned", hold=hold)
    assert record["disposition"] == receiver_policy.HOLD
    assert record["accepted"] is False
    assert record["hold"]["condition_check"]["satisfied"] is False
    assert record["hold"]["re_evaluation_required"] is False


def test_a_dimension_condition_reads_the_verifier_dimension():
    hold = {
        "owner": "role:a",
        "condition": "the signer identity is not yet established",
        "condition_check": {
            "kind": receiver_policy.CONDITION_EVIDENCE_DIMENSION,
            "dimension": "signer_identity",
            "state": "not_established",
        },
        "deadline": FUTURE,
    }
    record = decide("clean-no-pin", hold=hold)
    check = record["hold"]["condition_check"]
    assert check["satisfied"] is True
    assert check["observed"] == "not_established"
    assert record["disposition"] == receiver_policy.HOLD
    assert record["accepted"] is False


@pytest.mark.parametrize(
    "check",
    [
        {"kind": "shell-command"},
        {"kind": "evidence-dimension", "dimension": "made_up", "state": "established"},
        {"kind": "evidence-dimension", "dimension": "signer_identity", "state": "maybe"},
        {"kind": "evidence-reason-absent", "reason": "  "},
        {"kind": "descriptive", "extra": True},
        {"kind": "evidence-reason-absent", "reason": "STALE", "extra": True},
    ],
)
def test_an_unsupported_condition_is_refused_at_policy_load(check):
    hold = {"owner": "role:a", "condition": "x", "deadline": FUTURE, "condition_check": check}
    with pytest.raises(ValueError):
        receiver_policy.policy_document(gate_policy(hold))


def test_an_unknown_hold_member_is_refused():
    hold = {**VALID_HOLD, "condition_script": "return true"}
    with pytest.raises(ValueError, match="hold carries unknown members"):
        receiver_policy.policy_document(gate_policy(hold))


# --- 1D. policy extensions: descriptive only, reserved namespace refused ----


def test_a_descriptive_extension_is_recorded_but_cannot_change_the_decision():
    base = decide("clean-no-pin")
    policy = gate_policy(
        extensions={
            "org.example.audit/ticket": {"critical": False, "value": "CHG-2026-12-27"},
        }
    )
    report, receipt = evidence("clean-no-pin")
    extended = receiver_policy.decide(
        report,
        receipt,
        policy=policy,
        observed_at=NOW,
        decided_at=NOW,
    )
    assert extended["policy_extensions"] == {"org.example.audit/ticket": "CHG-2026-12-27"}
    assert extended["disposition"] == base["disposition"]
    assert extended["accepted"] == base["accepted"]
    assert extended["receiver"]["policy_digest"] != base["receiver"]["policy_digest"]


@pytest.mark.parametrize(
    "extensions",
    [
        {"nti.receiver/secret": {"critical": False, "value": True}},
        {"org.example/ticket": {"critical": True, "value": "x"}},
        {"org.example/ticket": {"value": "x"}},
        {"not-namespaced": {"critical": False, "value": "x"}},
        {"org.example/ticket": {"critical": False, "value": "x", "unknown": 1}},
    ],
)
def test_reserved_or_critical_extensions_are_refused(extensions):
    with pytest.raises(ValueError):
        receiver_policy.policy_document(gate_policy(extensions=extensions))


# --- 1B. time trust: asserted, receiver-selected, or missing ----------------

def test_a_signed_instant_is_recorded_as_asserted_not_trusted():
    record = decide("clean-pinned")
    evaluation = record["evaluation"]
    assert evaluation["instant_source"] == "receipt.issued_at"
    assert evaluation["time_trust"] == receiver_policy.TIME_TRUST_ASSERTED
    assert evaluation["trusted"] is False


def test_a_policy_selected_instant_is_recorded_as_receiver_selected():
    report, receipt = evidence("clean-pinned")
    record = receiver_policy.evaluation_record(
        report,
        receipt,
        policy_name="authority-at-instant",
        explicit_instant="2026-12-26T10:00:05Z",
        observed_at=NOW,
        decided_at=NOW,
    )
    assert record["instant"] == "2026-12-26T10:00:05Z"
    assert record["instant_source"] == "--evaluate-at"
    assert record["time_trust"] == receiver_policy.TIME_TRUST_RECEIVER_SELECTED
    assert record["trusted"] is False


def test_an_execution_instant_is_read_from_the_observed_status():
    receipt = {
        "issued_at": "2027-05-01T09:00:00Z",
        "observed_status": {"recorded_at": "2027-05-01T09:30:00Z"},
    }
    report = {
        "final_verdict": "PASS",
        "reasons": [],
        "claims": {
            "time": {
                "instant": "2027-05-01T09:30:00Z",
                "instant_source": "observed_status.recorded_at",
            },
            "dimensions": {},
        },
    }
    record = receiver_policy.evaluation_record(
        report,
        receipt,
        policy_name="authority-at-execution",
        explicit_instant=None,
        observed_at=NOW,
        decided_at=NOW,
    )
    assert record["instant"] == "2027-05-01T09:30:00Z"
    assert record["instant_source"] == "observed_status.recorded_at"
    assert record["time_trust"] == receiver_policy.TIME_TRUST_ASSERTED
    assert record["instants"]["receipt_observation_at"] == "2027-05-01T09:30:00Z"


def test_an_acceptance_instant_is_read_from_the_signed_acceptance_block():
    receipt = {
        "issued_at": "2027-05-01T09:00:00Z",
        "acceptance": {"accepted_at": "2027-05-01T10:30:00Z"},
    }
    report = {
        "final_verdict": "PASS",
        "reasons": [],
        "claims": {
            "time": {
                "instant": "2027-05-01T10:30:00Z",
                "instant_source": "acceptance.accepted_at",
            },
            "dimensions": {},
        },
    }
    record = receiver_policy.evaluation_record(
        report,
        receipt,
        policy_name="authority-at-acceptance",
        explicit_instant=None,
        observed_at=NOW,
        decided_at=NOW,
    )
    assert record["instant"] == "2027-05-01T10:30:00Z"
    assert record["instant_source"] == "acceptance.accepted_at"
    assert record["time_trust"] == receiver_policy.TIME_TRUST_ASSERTED


def test_a_missing_acceptance_instant_is_not_replaced_by_wall_clock():
    record = decide("clean-pinned", evaluation="authority-at-acceptance")
    assert record["evaluation"]["instant"] is None
    assert record["evaluation"]["instant_source"] == "acceptance.accepted_at"
    assert record["evaluation"]["time_trust"] is None
    assert record["evaluation"]["missing_reason"]
    assert record["decision_status"] == receiver_policy.NOT_EVALUABLE
    assert record["disposition"] == receiver_policy.HOLD
    assert record["accepted"] is False


def test_an_explicit_instant_must_be_rfc3339_with_an_offset():
    receipt = {"issued_at": "2026-12-26T10:00:05Z"}
    report = {"final_verdict": "PASS", "reasons": [], "claims": {"dimensions": {}}}
    record = receiver_policy.evaluation_record(
        report,
        receipt,
        policy_name="authority-at-instant",
        explicit_instant="2026-12-26T10:00:05",
        observed_at=NOW,
        decided_at=NOW,
    )
    assert record["instant"] is None
    assert record["instant_source"] == "--evaluate-at"


# --- 1C. issuer authority is separate from key recognition -----------------

def test_issuer_authority_is_separate_from_key_recognition():
    trust = _trust_mod()
    store = _store()
    receipt = _receipt("clean-no-pin")
    block = _load_gate().trust_block(trust, store, receipt)
    assert block["accepted"] is True
    assert block["issuer_authorized"] is True
    # Narrow the issuer's authority without touching its key.
    store["issuers"][0]["authority"] = {"capabilities": ["reports:read"]}
    narrowed = _load_gate().trust_block(trust, store, receipt)
    assert narrowed["accepted"] is True
    assert narrowed["issuer_authorized"] is False
    assert narrowed["authority_reason"] == trust.AUTHORITY_DENIED


def test_an_issuer_without_authority_scope_reports_unconstrained():
    trust = _trust_mod()
    store = _store()
    del store["issuers"][0]["authority"]
    answer = trust.authority(store, "org:example-lab", "agent:a", "contract:expense-approval")
    assert answer.authorized is None
    assert answer.reason == trust.AUTHORITY_NOT_CONSTRAINED


def test_a_malformed_authority_scope_is_refused():
    store = _store()
    store["issuers"][0]["authority"] = {"capabilities": ["ok"], "unexpected": True}
    with pytest.raises(_trust_mod().TrustStoreError):
        _trust_mod().validate(store)


def test_an_unauthorized_issuer_refuses_clean_evidence():
    trust = _trust_mod()
    store = _store()
    store["issuers"][0]["authority"] = {"capabilities": ["reports:read"]}
    receipt = _receipt("clean-no-pin")
    block = _load_gate().trust_block(trust, store, receipt)
    report, _ = evidence("clean-no-pin")
    record = receiver_policy.decide(
        report,
        receipt,
        policy=gate_policy(),
        observed_at=NOW,
        decided_at=NOW,
        trust=block,
    )
    assert record["evidence"]["final_verdict"] == "PASS"
    assert record["trust"]["accepted"] is True
    assert record["trust"]["issuer_authorized"] is False
    assert record["disposition"] == receiver_policy.REFUSE
    assert record["reliance"]["reason"] == trust.AUTHORITY_DENIED


# --- 1E. the attestation names the receiver, policy and record --------------

def test_an_attested_decision_names_receiver_policy_and_record():
    from dilithium_py.ml_dsa import ML_DSA_87

    public, secret = ML_DSA_87.keygen()
    report, receipt = evidence("clean-pinned")
    record = receiver_policy.decide(
        report,
        receipt,
        policy=gate_policy(receiver_id="org:test-receiver"),
        observed_at=NOW,
        decided_at=NOW,
    )
    signed = receiver_policy.attest(record, secret, public)
    assert signed["receiver"]["id"] == "org:test-receiver"
    assert signed["attestation"]["receiver_id"] == "org:test-receiver"
    assert signed["receiver"]["policy_digest"] == receiver_policy.digest(gate_policy(receiver_id="org:test-receiver"))
    assert signed["record_digest"].startswith("sha256:")
    assert receiver_policy.verify_attestation(signed, public) is True

    tampered = json.loads(json.dumps(signed))
    tampered["record_digest"] = "sha256:" + "0" * 64
    assert receiver_policy.verify_attestation(tampered, public) is False


def test_a_later_decision_can_supersede_an_earlier_one_without_editing_it():
    report, receipt = evidence("clean-pinned")
    first = receiver_policy.decide(
        report,
        receipt,
        policy=gate_policy(receiver_id="org:test-receiver"),
        observed_at=NOW,
        decided_at=NOW,
    )
    second = receiver_policy.decide(
        report,
        receipt,
        policy=gate_policy(receiver_id="org:test-receiver"),
        observed_at=NOW,
        decided_at=NOW,
        supersedes=first["record_digest"],
    )
    assert first["supersedes"] is None
    assert second["supersedes"] == first["record_digest"]
    assert first["record_digest"] != second["record_digest"]


def test_an_attestation_needs_a_named_receiver():
    from dilithium_py.ml_dsa import ML_DSA_87

    public, secret = ML_DSA_87.keygen()
    with pytest.raises(ValueError, match="receiver.id"):
        receiver_policy.attest({"schema": receiver_policy.DECISION_SCHEMA}, secret, public)


def test_the_gate_uses_a_policy_defined_instant(tmp_path):
    policy = gate_policy(evaluation="authority-at-instant", receiver_id="org:test-receiver")
    policy["evaluation"]["evaluate_at"] = "2026-12-26T10:00:05Z"
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    rows = _gate_rows(
        ["--policy", str(path), "--case", "clean-pinned", "--decided-at", DECIDED, "--json"]
    )
    evaluation = rows["clean-pinned"]["evaluation"]
    assert evaluation["policy"] == "authority-at-instant"
    assert evaluation["instant"] == "2026-12-26T10:00:05Z"
    assert evaluation["instant_source"] == "--evaluate-at"
    assert evaluation["time_trust"] == receiver_policy.TIME_TRUST_RECEIVER_SELECTED
    assert rows["clean-pinned"]["disposition"] == receiver_policy.ACCEPT


def test_authority_at_instant_needs_a_valid_instant():
    policy = gate_policy(evaluation="authority-at-instant")
    with pytest.raises(ValueError, match="evaluate_at"):
        receiver_policy.policy_document(policy)
    policy["evaluation"]["evaluate_at"] = "not-a-time"
    with pytest.raises(ValueError, match="RFC 3339"):
        receiver_policy.policy_document(policy)


def test_an_unknown_evaluation_member_is_refused():
    policy = gate_policy()
    policy["evaluation"]["wall_clock"] = True
    with pytest.raises(ValueError, match="evaluation carries unknown members"):
        receiver_policy.policy_document(policy)


# --- Where the authority answer came from, and whether that is enough -------
#
# Finding, from an independent baseline evaluation: a PASS on the authority
# layer could rest on the issuer's own account of a status read and be read by a
# receiver as if the status source had answered. The verdict is the same in both
# cases; what differs is who said it. The report now names the provenance and the
# receiver policy can require the source's own signature, so the requirement is
# the receiver's decision instead of a guess about the verifier's default.

PROVENANCE = status_evidence.AUTHORITY_EVIDENCE


def review_report(name: str, *, pinned: bool = False) -> dict:
    """The verifier's report for one review-2026-12 case, with its own arguments.

    `pinned` names the signer key the receipt already carries, which is what a
    receiver does when it knows whose evidence it asked for. Without it the
    signer identity is `not_established` and every disposition is a hold, so a
    test about what an acceptance rests on has to pin first.
    """
    case = json.loads((REVIEW / "cases.json").read_text(encoding="utf-8"))[name]
    argv = ["--receipt", str(REVIEW / case["receipt"]), "--public-key", str(REVIEW / case["key"])]
    if pinned:
        receipt = json.loads((REVIEW / case["receipt"]).read_text(encoding="utf-8"))
        argv += ["--signer-key-id", receipt["signing_key_id"]]
    if case.get("status_evidence"):
        argv += [
            "--status-evidence",
            str(REVIEW / case["status_evidence"]),
            "--status-evidence-key",
            str(REVIEW / case["status_key"]),
            "--status-source",
            case["status_source"],
        ]
    if case.get("require_status_evidence"):
        argv.append("--require-status-evidence")
    _, report = run_cli([*argv, "--json"])
    return report, json.loads((REVIEW / case["receipt"]).read_text(encoding="utf-8"))


def test_a_clean_receipt_reports_the_issuers_own_account():
    """Nothing independent was supplied, and the report says so instead of implying otherwise."""
    report, _ = review_report("allow-clean")
    assert report["authority_verdict"] == "PASS"
    assert report["authority_evidence"] == status_evidence.EVIDENCE_ISSUER_ACCOUNT
    assert report["authority_evidence"] in PROVENANCE


def test_a_verified_status_response_reports_the_source():
    report, _ = review_report("allow-clean-with-response")
    assert report["authority_verdict"] == "PASS"
    assert report["authority_evidence"] == status_evidence.EVIDENCE_STATUS_SOURCE


def test_a_tampered_status_response_is_not_reported_as_the_source():
    """The bytes of the answer do not verify, so it cannot stand for the source's word."""
    report, _ = review_report("allow-clean-tampered-response")
    assert report["final_verdict"] == "FAIL"
    assert report["authority_evidence"] == status_evidence.EVIDENCE_UNVERIFIED_SOURCE


def test_a_required_but_absent_response_reports_absent():
    """The layer was asked and could not answer: INCONCLUSIVE, and the answer is missing."""
    report, _ = review_report("allow-clean-response-required-absent")
    assert report["authority_verdict"] == cli.INCONCLUSIVE
    assert report["authority_evidence"] == status_evidence.EVIDENCE_ABSENT
    assert report["final_verdict"] == cli.INCONCLUSIVE


def test_a_stale_status_answer_keeps_its_provenance_and_its_reason():
    """A read that does not describe the instant is still a read the source signed."""
    report, _ = review_report("allow-response-stale")
    assert report["final_verdict"] == "INCONCLUSIVE"
    assert report["authority_evidence"] == status_evidence.EVIDENCE_STATUS_SOURCE
    assert report["reasons"] == [cli.STALE]


def test_a_layer_that_was_not_reached_names_no_provenance():
    """No answer, so no source for it: `None`, not a default that hides the gap."""
    report, _ = evidence("edited-after-sealing")
    assert report["authority_verdict"] == cli.NOT_EVALUATED
    assert report["authority_evidence"] is None


def test_a_layer_that_was_not_asked_names_no_provenance():
    report, _ = evidence("self-declared-pass")
    assert report["authority_verdict"] == cli.NOT_APPLICABLE
    assert report["authority_evidence"] is None


def _policy_requiring_source_signature() -> dict:
    policy = gate_policy()
    policy["status_evidence"] = {"require_source_signature": True}
    return policy


def _decide_with(report: dict, receipt: dict, policy: dict) -> dict:
    return receiver_policy.decide(
        report,
        receipt,
        policy=policy,
        observed_at=NOW,
        decided_at=NOW,
        case="provenance",
    )


def test_a_receiver_that_requires_the_source_signature_holds_the_issuers_account():
    report, receipt = review_report("allow-clean", pinned=True)
    assert report["final_verdict"] == "PASS"
    record = _decide_with(report, receipt, _policy_requiring_source_signature())
    assert record["evidence"]["authority_evidence"] == status_evidence.EVIDENCE_ISSUER_ACCOUNT
    assert record["disposition"] == receiver_policy.HOLD
    assert record["accepted"] is False
    assert record["reliance"]["reason"] == "status_source_signature_required"
    assert record["hold"]["state"] == receiver_policy.OPEN


def test_the_same_receiver_accepts_when_the_source_answered():
    report, receipt = review_report("allow-clean-with-response", pinned=True)
    record = _decide_with(report, receipt, _policy_requiring_source_signature())
    assert record["evidence"]["authority_evidence"] == status_evidence.EVIDENCE_STATUS_SOURCE
    assert record["disposition"] == receiver_policy.ACCEPT
    assert record["accepted"] is True
    assert "reliance" not in record


def test_a_receiver_that_does_not_require_it_is_unaffected():
    """The opt-out is the default: no policy member, no extra condition."""
    report, receipt = review_report("allow-clean", pinned=True)
    record = _decide_with(report, receipt, gate_policy())
    assert record["evidence"]["authority_evidence"] == status_evidence.EVIDENCE_ISSUER_ACCOUNT
    assert record.get("reliance") is None


def test_a_failing_receipt_is_still_refused_by_a_requiring_receiver():
    """The requirement never softens a refusal into a hold."""
    report, receipt = review_report("allow-clean-tampered-response")
    record = _decide_with(report, receipt, _policy_requiring_source_signature())
    assert record["disposition"] == receiver_policy.REFUSE
    assert record["accepted"] is False


def test_the_status_evidence_policy_member_is_closed():
    policy = _policy_requiring_source_signature()
    policy["status_evidence"]["accept_anything"] = True
    with pytest.raises(ValueError, match="status_evidence carries unknown members"):
        receiver_policy.policy_document(policy)
    policy = gate_policy()
    policy["status_evidence"] = {"require_source_signature": "yes"}
    with pytest.raises(ValueError, match="require_source_signature must be a boolean"):
        receiver_policy.policy_document(policy)
