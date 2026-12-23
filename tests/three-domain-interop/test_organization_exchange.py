"""Domain one, exercised the way an operator would: as two programs.

The tests run the producer and consumer as subprocesses with separate working
state. Calling their functions in-process would let a shared bug pass, which is
the failure this domain is specifically about.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "organization-evidence-exchange"


def run(script, *args, cwd=EXAMPLE):
    return subprocess.run(
        [sys.executable, script, *args], cwd=cwd, capture_output=True, text=True, timeout=600
    )


@pytest.fixture(scope="module")
def produced():
    # The receiver's replay memory is state, and state from an earlier run would
    # turn every case into a replay. Each module run starts from nothing.
    for directory in ("state", "reports", "incoming"):
        path = EXAMPLE / "run" / directory
        if path.exists():
            for item in path.glob("*"):
                if item.is_file():
                    item.unlink()
    completed = run("produce.py", "--scenario", "all")
    assert completed.returncode == 0, completed.stderr
    policy = run("consume.py", "--init-policy")
    assert policy.returncode == 0, policy.stderr
    return EXAMPLE / "run" / "bundles"


def consume(bundle, *extra):
    completed = run("consume.py", "--bundle", str(bundle), "--json", *extra)
    assert completed.stdout.strip().startswith("{"), completed.stderr
    return json.loads(completed.stdout), completed.returncode


def test_the_demonstration_agrees_with_its_own_expected_verdicts():
    completed = run("demo.py")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "all cases behaved as expected" in completed.stdout


def test_a_clean_bundle_passes(produced):
    payload, code = consume(produced / "clean.json")
    assert payload["final_verdict"] == "PASS"
    assert code == 0
    assert payload["layers"]["issuer_trust"]["verdict"] == "PASS"
    assert payload["evidence"]["effect"]["status"] == "provider_claim_only"


def test_a_modified_receipt_fails(produced):
    payload, code = consume(produced / "modified.json")
    assert payload["final_verdict"] == "FAIL"
    assert code == 1
    assert payload["layers"]["integrity"]["verdict"] == "FAIL"


def test_missing_required_evidence_is_inconclusive(produced):
    payload, code = consume(produced / "missing-evidence.json")
    assert payload["final_verdict"] == "INCONCLUSIVE"
    assert code == 2
    assert payload["layers"]["required_evidence"]["verdict"] == "INCONCLUSIVE"
    assert payload["layers"]["authority"]["verdict"] == "INCONCLUSIVE"


def test_an_untrusted_issuer_fails_even_though_the_signature_verifies(produced):
    payload, _ = consume(produced / "untrusted.json")
    assert payload["final_verdict"] == "FAIL"
    assert payload["layers"]["issuer_trust"]["verdict"] == "FAIL"
    # The receipt claims org:alpha, which B does accept, but the key that signed
    # it is not one B holds for that issuer: impersonation, caught by the key.
    assert "key_not_registered_for_issuer" in payload["layers"]["issuer_trust"]["reasons"][0]

    # The same bytes, verified against the key that actually signed them, pass
    # the integrity layer: the refusal is about trust, not about mathematics.
    sys.path.insert(0, str(EXAMPLE.parents[1] / "packages" / "nti-three-domain"))
    from nti_domain import verify

    bundle = json.loads((produced / "untrusted.json").read_text(encoding="utf-8"))
    receipt_path = EXAMPLE / "run" / "incoming" / "untrusted-check.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(bundle["receipt"]), encoding="utf-8")
    key_hex = (EXAMPLE / "run" / "keys" / "org-gamma-unvetted.pub").read_text().strip()
    assert verify.run_conformance(receipt_path, key_hex)["integrity_verdict"] == "PASS"


def test_a_replayed_receipt_is_refused_and_a_warned_one_is_not(produced, tmp_path):
    state = tmp_path / "replay.json"
    first, _ = consume(produced / "replay.json", "--replay-state", str(state))
    second, code = consume(produced / "replay.json", "--replay-state", str(state))
    assert first["final_verdict"] == "PASS"
    assert second["final_verdict"] == "FAIL"
    assert code == 1
    assert second["layers"]["replay"]["verdict"] == "FAIL"

    warned, _ = consume(
        produced / "replay.json", "--replay-state", str(state), "--replay-policy", "warn"
    )
    assert warned["final_verdict"] == "PASS"
    assert any("policy warn" in item for item in warned["layers"]["replay"]["reasons"])


def test_key_rotation_bounds_what_a_retired_key_can_sign(produced):
    before, _ = consume(produced / "rotation-before.json")
    after, code = consume(produced / "rotation-after.json")
    replacement, _ = consume(produced / "rotation-new-key.json")
    assert before["final_verdict"] == "PASS"
    assert after["final_verdict"] == "FAIL"
    assert "key_revoked_before_issue" in after["layers"]["issuer_trust"]["reasons"][0]
    assert replacement["final_verdict"] == "PASS"
    assert code == 1


def test_an_edited_bundle_is_refused_before_verification(produced, tmp_path):
    document = json.loads((produced / "clean.json").read_text(encoding="utf-8"))
    document["attachments"]["observation"]["independent_source"] = "org:beta:forged"
    target = tmp_path / "edited.json"
    target.write_text(json.dumps(document), encoding="utf-8")
    completed = run("consume.py", "--bundle", str(target), "--json")
    assert completed.returncode != 0
    assert "does not match its content" in completed.stderr
