"""Issue 161: a receipt signed over the wrong effect must fail, not pass.

The c' case is the one that matters. A gate that mutates the effect before
signing produces a receipt that is well formed, correctly signed, and commits to
something nobody approved. Without a supplied expectation the verifier has
nothing to compare against, so the only defence is a caller who brings the
authorised digest with them.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from nti_conformance.canonical import canonical_bytes, sha256_hex
from nti_conformance.cli import FAIL, INCONCLUSIVE, PASS, _check_expected_effect, check_receipt

FIXTURES = Path(__file__).parent / "fixtures"
RECEIPT = FIXTURES / "WIMSE-EX-01-execution-observed.json"
KEY = FIXTURES / "WIMSE-EX-01.pub"
V3 = Path(__file__).parents[3] / "interop" / "wimse-v3"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def key_bytes():
    return bytes.fromhex(KEY.read_text().strip())


def test_absent_input_changes_nothing():
    receipt = load(RECEIPT)
    without = check_receipt(receipt, key_bytes())
    explicit_none = check_receipt(receipt, key_bytes(), expected_payload_hash=None)
    assert without.final == explicit_none.final
    assert without.failures == explicit_none.failures
    assert without.undecidable == explicit_none.undecidable


def test_equal_digest_leaves_the_verdict_alone():
    receipt = load(RECEIPT)
    baseline = check_receipt(receipt, key_bytes())
    compared = check_receipt(receipt, key_bytes(), expected_payload_hash=receipt["action"]["payload_hash"])
    assert compared.final == baseline.final == PASS
    assert compared.integrity_failures == []


def test_a_receipt_signed_over_another_effect_fails():
    receipt = load(RECEIPT)
    authorised = sha256_hex(canonical_bytes({"amount": 10, "currency": "USD"}))
    assert authorised != receipt["action"]["payload_hash"]
    checks = check_receipt(receipt, key_bytes(), expected_payload_hash=authorised)
    assert checks.integrity == FAIL
    assert checks.final == FAIL
    message = " ".join(checks.integrity_failures)
    assert receipt["action"]["payload_hash"] in message
    assert authorised in message


def test_a_receipt_without_a_payload_hash_is_inconclusive():
    # Deleting the field from a signed receipt would break the root and be a
    # different failure, so the comparison is exercised where it lives.
    failures, undecidable = _check_expected_effect({"action": {"actor": "a"}}, "0" * 64)
    assert failures == []
    assert any("cannot be compared" in item for item in undecidable)


def test_a_malformed_expectation_is_inconclusive_not_a_failure():
    receipt = load(RECEIPT)
    checks = check_receipt(receipt, key_bytes(), expected_payload_hash="not-a-digest")
    assert checks.integrity_failures == []
    assert checks.final == INCONCLUSIVE


def test_the_failure_is_in_the_integrity_layer_not_the_authority_layer():
    receipt = load(RECEIPT)
    checks = check_receipt(receipt, key_bytes(), expected_payload_hash="1" * 64)
    assert checks.integrity == FAIL
    assert checks.authority == PASS


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "nti_conformance.cli", *args],
        capture_output=True,
        text=True,
    )


def test_cli_exit_code_and_json_carry_the_comparison():
    receipt = load(RECEIPT)
    wrong = "2" * 64
    completed = run_cli(
        "--receipt", str(RECEIPT), "--public-key", str(KEY), "--expected-payload-hash", wrong, "--json"
    )
    assert completed.returncode == 1, completed.stdout + completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["final_verdict"] == FAIL
    assert payload["integrity_verdict"] == FAIL
    assert payload["expected_payload_hash"] == wrong


def test_cli_without_the_flag_still_passes_the_clean_fixture():
    completed = run_cli("--receipt", str(RECEIPT), "--public-key", str(KEY))
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.startswith("PASS")


@pytest.mark.parametrize("case", ["receipt-v3-clean.json"])
def test_published_v3_vectors_are_unaffected_when_the_flag_is_absent(case):
    """Compatibility: the 0.5.0 verdict table must not move.

    The new input is opt-in, so every case in the published table has to answer
    exactly as it did before. This test reads the table rather than restating it.
    """
    cases = load(V3 / "cases.json")
    for name, expected in cases.items():
        if name.startswith("_"):
            continue
        receipt = load(V3 / expected["receipt"])
        checks = check_receipt(
            receipt,
            bytes.fromhex((V3 / "keys" / "WIMSE-V3-EX-01.pub").read_text().strip()),
            mode=expected.get("mode", "local"),
            trust_store=load(V3 / expected["trust_store"]) if expected.get("trust_store") else None,
            state=load(V3 / expected["state"]) if expected.get("state") else None,
        )
        assert checks.final == expected["final_verdict"], name


def test_a_full_length_ml_dsa_87_key_hex_is_accepted_as_hex():
    """Regression: a 2592-byte key is 5184 hex characters, which is not a path.

    `Path.exists()` raises ENAMETOOLONG for a string that long, so the verifier
    used to crash on the most natural way to pass an ML-DSA-87 public key.
    """
    from nti_conformance.cli import _is_file, _read_key

    long_hex = "ab" * 2592
    assert _is_file(long_hex) is False
    assert _read_key(long_hex) == bytes.fromhex(long_hex)


def test_a_key_passed_as_hex_verifies_end_to_end():
    completed = run_cli(
        "--receipt", str(RECEIPT), "--public-key", KEY.read_text().strip(), "--json"
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["final_verdict"] == "PASS"
    assert payload["integrity_verdict"] == "PASS"


def test_a_prefixed_digest_is_the_same_digest():
    """Key ids here are written with the prefix, so callers paste it."""
    receipt = load(RECEIPT)
    bare = receipt["action"]["payload_hash"]
    same = _check_expected_effect(receipt, f"sha256:{bare}")
    assert same == ([], [])


def test_a_prefixed_digest_that_differs_still_fails():
    receipt = load(RECEIPT)
    failures, unknowns = _check_expected_effect(receipt, "sha256:" + "1" * 64)
    assert unknowns == []
    assert "nobody approved" in failures[0]


def test_a_short_digest_says_what_to_pass_instead():
    receipt = load(RECEIPT)
    failures, unknowns = _check_expected_effect(receipt, "sha256:abc")
    assert failures == []
    assert "64 hex characters" in unknowns[0]
