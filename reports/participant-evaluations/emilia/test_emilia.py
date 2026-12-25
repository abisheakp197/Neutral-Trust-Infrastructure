"""EMILIA authorization-timing bundle: the claims this exercise makes, asserted.

Each test names the thing a reader is entitled to check without trusting the
README: that the same bytes yield two verdicts under two rules, that an absent
withdrawal time is an unknown rather than a proven failure, and that the
conformance verifier states what it does and does not establish.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, cwd=HERE)


def evaluate(policy: str, bundle: str | None = None, acceptance: str | None = None) -> tuple[str, int]:
    args = ["evaluate.py", "--policy", policy, "--json"]
    if bundle:
        args += ["--bundle", bundle]
    if acceptance:
        args += ["--acceptance", acceptance]
    completed = run(*args)
    verdict = json.loads(completed.stdout)["final_verdict"] if completed.stdout.strip() else ""
    return verdict, completed.returncode


def test_authority_committed_at_signing_passes():
    assert evaluate("policy/authority-at-signing.json") == ("PASS", 0)


def test_authority_required_at_acceptance_fails():
    assert evaluate("policy/authority-at-acceptance.json") == ("FAIL", 1)


def test_withdrawal_with_unknown_time_is_inconclusive():
    assert evaluate("policy/authority-at-acceptance.json", "bundles-missing-when") == ("INCONCLUSIVE", 2)


def test_the_two_cases_evaluate_identical_receipt_bytes():
    """The rule is the only difference, so the evidence must not be."""
    digests = {
        name: hashlib.sha256((HERE / "bundles" / name).read_bytes()).hexdigest()
        for name in ("receipt-signing.json", "receipt-acceptance.json", "authority.json", "revocation.json")
    }
    first = json.loads(run("evaluate.py", "--policy", "policy/authority-at-signing.json", "--json").stdout)
    second = json.loads(run("evaluate.py", "--policy", "policy/authority-at-acceptance.json", "--json").stdout)
    assert first["final_verdict"] != second["final_verdict"]
    for name, digest in digests.items():
        assert hashlib.sha256((HERE / "bundles" / name).read_bytes()).hexdigest() == digest


def test_no_policy_is_a_usage_error_not_a_verdict():
    assert run("evaluate.py").returncode == 64


def test_policy_without_an_instant_is_refused(tmp_path):
    partial = tmp_path / "policy.json"
    partial.write_text(json.dumps({"schema": "nti.emilia.authority-rule/1", "policy_id": "policy:x/1"}))
    completed = run("evaluate.py", "--policy", str(partial))
    assert completed.returncode == 64
    assert "infer" in completed.stderr


def test_a_policy_naming_an_unknown_instant_is_refused(tmp_path):
    partial = tmp_path / "policy.json"
    partial.write_text(json.dumps({
        "schema": "nti.emilia.authority-rule/1",
        "policy_id": "policy:x/1",
        "evaluate_authority_at": "whenever.it.feels.right",
    }))
    assert run("evaluate.py", "--policy", str(partial)).returncode != 0


def test_conformance_now_catches_a_receipt_whose_status_says_revoked():
    """The defect this exercise reported, and the correction it produced.

    Until this revision, nti-conformance answered PASS for
    `receipt-acceptance.json`: the bytes were intact, the signature verified, and
    nothing compared the decision with the status the same receipt carries. The
    exercise documented that as a limitation. It is now a failure, because the
    receipt contradicts itself: it says Allow, and it says the authority was
    revoked at 10:15, and it was issued at 10:30.

    This test asserted the old behaviour. It asserts the new one, and says so, so
    that the change is visible rather than a quietly edited expectation.
    """
    completed = run(
        "-m", "nti_conformance.cli",
        "--receipt", str(HERE / "bundles" / "receipt-acceptance.json"),
        "--public-key", str(HERE / "bundles" / "keys" / "gate.pub"),
    )
    assert completed.returncode == 1
    assert completed.stdout.startswith("FAIL")
    assert "revoked at 2027-02-10T10:15:00Z" in completed.stdout
    assert "issued_at 2027-02-10T10:30:00Z" in completed.stdout
    assert "authorized execution: contradicted" in completed.stdout
    receipt = json.loads((HERE / "bundles" / "receipt-acceptance.json").read_text())
    assert receipt["observed_status"]["reason_code"] == "revoked"
    assert receipt["observed_status"]["revoked_at"] == "2027-02-10T10:15:00Z"
    assert receipt["decision"] == "Allow"


def test_conformance_still_passes_the_receipt_that_does_not_contradict_itself():
    """The other half of the same change: a PASS that states what it is not."""
    completed = run(
        "-m", "nti_conformance.cli",
        "--receipt", str(HERE / "bundles" / "receipt-signing.json"),
        "--public-key", str(HERE / "bundles" / "keys" / "gate.pub"),
    )
    assert completed.returncode == 0
    assert completed.stdout.startswith("PASS")
    assert "NOT-AN-AUTHORIZATION-CLAIM" in completed.stdout
    assert "authorized execution: not_established" in completed.stdout


def test_asking_the_authorization_question_makes_a_gap_inconclusive():
    """Without the flag the verdict answers about bytes; with it, about authority."""
    completed = run(
        "-m", "nti_conformance.cli",
        "--receipt", str(HERE / "bundles" / "receipt-signing.json"),
        "--public-key", str(HERE / "bundles" / "keys" / "gate.pub"),
        "--require-authorized-execution",
    )
    assert completed.returncode == 2
    assert completed.stdout.startswith("INCONCLUSIVE")


TRANSCRIPTS = pathlib.Path(__file__).parent / "transcripts"


@pytest.mark.parametrize("path", sorted(TRANSCRIPTS.glob("*.txt")), ids=lambda p: p.stem)
def test_each_transcript_is_what_the_command_prints_today(path):
    """A transcript that no longer matches the code is a claim, not evidence.

    Replaying it here means a change to the verifier's output fails this test
    instead of leaving a document behind that says something the tool no longer
    says. The recorded exit status is replayed the same way: the `$ echo` line is
    part of the transcript, so it is reproduced rather than asserted.
    """
    lines = path.read_text().splitlines()
    assert lines[0].startswith("$ "), f"{path.name} must open with the command it records"
    command = lines[0][2:].split("   # run from")[0]
    recorded = "\n".join(lines[1:]).strip()
    completed = subprocess.run(command, shell=True, cwd=path.parents[4], capture_output=True, text=True)
    actual = (completed.stdout + completed.stderr).rstrip("\n")
    actual += f'\n$ echo "EXIT=$?"\nEXIT={completed.returncode}'
    assert actual == recorded, f"{path.name} no longer matches the code"


def test_supplier_acceptance_time_control_changes_only_the_acceptance_record():
    """Iman's control: fixed signing receipt and withdrawal, two acceptance times."""
    policy = "policy/authority-at-supplier-acceptance.json"
    assert evaluate(policy, "bundles-control", "acceptance-1000.json") == ("PASS", 0)
    assert evaluate(policy, "bundles-control", "acceptance-1030.json") == ("FAIL", 1)
    assert evaluate(policy, "bundles-control-missing-when", "acceptance-1030.json") == ("INCONCLUSIVE", 2)


def test_control_keeps_the_signing_receipt_and_withdrawal_bytes_fixed():
    """Both acceptance runs read the same signed evidence for everything else."""
    bundle = HERE / "bundles-control"
    fixed = ("order.json", "authority.json", "receipt-signing.json", "revocation.json", "keys/company.pub", "keys/gate.pub", "keys/supplier.pub")
    before = {name: hashlib.sha256((bundle / name).read_bytes()).hexdigest() for name in fixed}
    early = json.loads(run("evaluate.py", "--policy", "policy/authority-at-supplier-acceptance.json",
                           "--bundle", "bundles-control", "--acceptance", "acceptance-1000.json", "--json").stdout)
    late = json.loads(run("evaluate.py", "--policy", "policy/authority-at-supplier-acceptance.json",
                          "--bundle", "bundles-control", "--acceptance", "acceptance-1030.json", "--json").stdout)
    assert early["instant"] == "2027-02-10T10:00:00Z"
    assert late["instant"] == "2027-02-10T10:30:00Z"
    assert early["layers"]["acceptance_signature"] == "PASS"
    assert late["layers"]["acceptance_signature"] == "PASS"
    assert early["layers"]["acceptance_timing"] == "PASS"
    assert late["layers"]["acceptance_timing"] == "PASS"
    after = {name: hashlib.sha256((bundle / name).read_bytes()).hexdigest() for name in fixed}
    assert before == after
    early_record = json.loads((bundle / "acceptance-1000.json").read_text())
    late_record = json.loads((bundle / "acceptance-1030.json").read_text())
    assert early_record["signature"]["alg"] == "ML-DSA-87"
    assert early_record["supplier_id"] == late_record["supplier_id"] == "org:supplier-a"
    assert early_record["order_digest"] == late_record["order_digest"]
    assert early_record["received_at"] == "2027-02-10T09:55:00Z"
    assert late_record["received_at"] == "2027-02-10T10:10:00Z"
    assert late_record["received_at"] < "2027-02-10T10:15:00Z" < late_record["accepted_at"]
    assert early_record["accepted_at"] != late_record["accepted_at"]


def test_control_without_a_supplier_acceptance_record_does_not_guess_the_signing_time():
    """No acceptance record means no acceptance instant; the signing time is not a substitute."""
    assert evaluate(
        "policy/authority-at-supplier-acceptance.json",
        "bundles-control",
        "no-such-acceptance.json",
    ) == ("INCONCLUSIVE", 2)
