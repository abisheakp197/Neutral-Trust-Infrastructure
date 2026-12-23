"""Domain three: reconciliation against a contract the consumer wrote itself."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "machine-to-machine-reconciliation"


def run(script, *args):
    return subprocess.run(
        [sys.executable, script, *args], cwd=EXAMPLE, capture_output=True, text=True, timeout=900
    )


def reconcile(scenario, *extra):
    # A fresh consumer replay memory per call, so the demonstration run that
    # happened earlier cannot turn this reconciliation into a replay.
    if "--replay-state" not in extra:
        extra = (*extra, "--replay-state", str(Path(tempfile.mkdtemp()) / "consumer.json"))
    completed = run("reconcile.py", "--scenario", scenario, "--json", *extra)
    assert completed.stdout.strip().startswith("{"), completed.stdout + completed.stderr
    return json.loads(completed.stdout)


@pytest.fixture(scope="module")
def demonstrated():
    completed = run("demo.py")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed.stdout


def test_the_demonstration_agrees_with_its_own_expected_states(demonstrated):
    assert "all cases behaved as expected" in demonstrated


def test_agreement_between_claim_observation_and_contract_is_matched(demonstrated):
    payload = reconcile("clean")
    assert payload["state"] == "MATCHED"
    assert payload["verification"]["final_verdict"] == "PASS"
    assert payload["quantities"]["claimed"] == payload["quantities"]["observed"] == 2400


def test_a_shortfall_is_a_mismatch(demonstrated):
    payload = reconcile("quantity-short")
    assert payload["state"] == "MISMATCH"
    assert payload["quantities"]["observed"] == 1000
    assert "2400" in payload["reasons"][0]


def test_an_artifact_that_is_not_the_one_the_receipt_names_is_a_mismatch(demonstrated):
    payload = reconcile("output-mismatch")
    assert payload["state"] == "MISMATCH"
    assert payload["verification"]["layers"]["effect_binding"]["verdict"] == "FAIL"


def test_a_claim_with_no_observation_is_unverified_not_matched(demonstrated):
    payload = reconcile("no-observation")
    assert payload["state"] == "UNVERIFIED"
    assert payload["facts"]["independent_observation"]["basis"] == "provider_claim"


def test_a_contradiction_between_provider_and_meter_is_disputed(demonstrated):
    payload = reconcile("dispute")
    assert payload["state"] == "DISPUTED"
    assert payload["quantities"]["claimed"] == 2400
    assert payload["quantities"]["observed"] == 1000
    assert payload["facts"]["provider_claim"]["basis"] == "provider_claim"
    assert payload["facts"]["independent_observation"]["basis"] == "independent_observation"


def test_nothing_settles_anything(demonstrated):
    payload = reconcile("clean")
    assert payload["settlement"]["performed"] is False
    assert "no payment" in payload["settlement"]["note"]


def test_a_repeated_request_does_not_run_the_job_twice(demonstrated):
    ledger = json.loads((EXAMPLE / "run" / "state" / "provider-ledger.json").read_text(encoding="utf-8"))
    assert len(ledger["requests"]) == 5
    for entry in ledger["requests"].values():
        assert entry["job_runs"] == 1


def test_a_replayed_receipt_is_not_reconciled_twice(demonstrated, tmp_path):
    state = tmp_path / "consumer-replay.json"
    first = reconcile("clean", "--replay-state", str(state))
    second = reconcile("clean", "--replay-state", str(state))
    assert first["state"] == "MATCHED"
    assert second["state"] == "MISMATCH"
    assert second["verification"]["layers"]["replay"]["verdict"] == "FAIL"


def test_an_observation_signed_by_the_wrong_key_is_not_relied_on(demonstrated, tmp_path):
    """A meter's record is worth something only if it verifies."""
    import shutil

    source = EXAMPLE / "run" / "evidence" / "clean.observation.json"
    record = json.loads(source.read_text(encoding="utf-8"))
    record["units_observed"] = 9999
    tampered = EXAMPLE / "run" / "evidence" / "tampered-observation.json"
    tampered.write_text(json.dumps(record), encoding="utf-8")
    shutil.copy(EXAMPLE / "run" / "evidence" / "clean.observation.json",
                EXAMPLE / "run" / "evidence" / "clean.observation.original.json")
    try:
        shutil.copy(tampered, source)
        payload = reconcile("clean", "--replay-state", str(tmp_path / "tampered.json"))
        assert payload["state"] == "UNVERIFIED"
        assert payload["facts"]["independent_observation"]["basis"] == "provider_claim"
        assert "does not verify" in payload["reasons"][0]
    finally:
        shutil.copy(EXAMPLE / "run" / "evidence" / "clean.observation.original.json", source)
        tampered.unlink(missing_ok=True)
        (EXAMPLE / "run" / "evidence" / "clean.observation.original.json").unlink(missing_ok=True)
