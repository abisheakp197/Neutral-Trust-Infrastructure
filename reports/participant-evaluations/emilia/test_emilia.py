"""EMILIA authorization-timing bundle: the claims this exercise makes, asserted.

Each test names the thing a reader is entitled to check without trusting the
README: that the same bytes yield two verdicts under two rules, that an absent
withdrawal time is an unknown rather than a proven failure, and that the
conformance verifier on its own does not answer the authorization question.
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


def evaluate(policy: str, bundle: str | None = None) -> tuple[str, int]:
    args = ["evaluate.py", "--policy", policy, "--json"]
    if bundle:
        args += ["--bundle", bundle]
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


def test_conformance_alone_passes_a_receipt_whose_status_says_revoked():
    """The limitation this exercise is built to expose, asserted rather than described.

    nti-conformance has no input for a company rule and does not compare the
    status it carries with the decision it carries. A reader who takes its PASS
    as an authorization answer is taking it one layer too far.
    """
    completed = run(
        "-m", "nti_conformance.cli",
        "--receipt", str(HERE / "bundles" / "receipt-acceptance.json"),
        "--public-key", str(HERE / "bundles" / "keys" / "gate.pub"),
    )
    assert completed.returncode == 0
    assert completed.stdout.startswith("PASS")
    receipt = json.loads((HERE / "bundles" / "receipt-acceptance.json").read_text())
    assert receipt["observed_status"]["reason_code"] == "revoked"
    assert receipt["observed_status"]["revoked_at"] == "2027-02-10T10:15:00Z"
    assert receipt["decision"] == "Allow"
