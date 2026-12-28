"""The eight sealed-evidence cases, and the receiver that reads them.

Each case is a signed artifact, so these are statements about bytes rather than
about this package's fixtures. Two properties are checked that a verdict alone
cannot show: that the two parties really are two keys, and that a `PASS` from an
unpinned party never becomes an admission at the gate.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
CASES_DIR = ROOT / "interop" / "uibc-eight"
CASES = json.loads((CASES_DIR / "cases.json").read_text(encoding="utf-8"))
NAMES = sorted(name for name in CASES if not name.startswith("_"))


def run_case(capsys, name: str) -> tuple[int, dict]:
    case = CASES[name]
    argv = [
        "--receipt",
        str(CASES_DIR / case["receipt"]),
        "--public-key",
        str(CASES_DIR / case["key"]),
        "--json",
        *case.get("args", []),
    ]
    code = cli.main(argv)
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("name", NAMES)
def test_each_case_answers_as_pinned(name, capsys):
    case = CASES[name]
    code, out = run_case(capsys, name)
    assert out["integrity_verdict"] == case["integrity_verdict"], out["integrity"]
    assert out["authority_verdict"] == case["authority_verdict"], out["authority"]
    assert out["final_verdict"] == case["final_verdict"]
    assert out["reasons"] == case["reasons"], out["reasons"]
    assert code == case["exit"], case["why"]
    dimensions = out["claims"]["dimensions"] if out["claims"] else {}
    assert (dimensions.get("signer_identity") or {}).get("state") == case["signer_identity"]
    if "authorization_status" in case:
        assert out["authorization_status"] == case["authorization_status"]
    if "authority_applicable" in case:
        assert out["authority_applicable"] is case["authority_applicable"]


def test_the_two_parties_are_two_keys_and_not_one_key_renamed():
    """A case matrix that renames a key id proves nothing about identity."""
    victim = bytes.fromhex((CASES_DIR / "keys" / "VICTIM.pub").read_text().strip())
    attacker = bytes.fromhex((CASES_DIR / "keys" / "ATTACKER.pub").read_text().strip())
    assert victim != attacker
    assert len(victim) == len(attacker)
    victim_id = "sha256:" + hashlib.sha256(victim).hexdigest()
    attacker_id = "sha256:" + hashlib.sha256(attacker).hexdigest()

    clean = json.loads((CASES_DIR / "receipts" / "clean.json").read_text(encoding="utf-8"))
    attacker_receipt = json.loads((CASES_DIR / "receipts" / "attacker.json").read_text(encoding="utf-8"))
    assert clean["signature"]["key_id"] == victim_id
    assert attacker_receipt["signature"]["key_id"] == attacker_id
    # The attacker's signature verifies under the attacker's key and not the
    # victim's, so the two rows differ in who signed, not in what was claimed.
    assert cli.check_receipt(attacker_receipt, attacker).integrity == "PASS"
    assert cli.check_receipt(attacker_receipt, victim).integrity == "FAIL"


def test_an_unpinned_pass_is_not_an_admission_at_the_gate():
    """The receiver's policy, run for real rather than restated here."""
    completed = subprocess.run(
        [sys.executable, str(CASES_DIR / "receiver.py"), "--decided-at", "2026-12-27T00:00:00Z", "--json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert completed.returncode == 0, completed.stderr
    rows = {row["case"]: row for row in json.loads(completed.stdout)["rows"]}

    assert rows["clean-no-pin"]["disposition"] == "HOLD", rows["clean-no-pin"]
    assert rows["clean-pinned"]["disposition"] == "ACCEPT_EVIDENCE_ONLY"
    assert rows["edited-after-sealing"]["disposition"] == "REFUSE"
    assert rows["evidence-removed-declared"]["disposition"] == "HOLD"
    assert rows["attacker-no-pin"]["disposition"] == "REFUSE"
    assert rows["attacker-pinned"]["disposition"] == "REFUSE"
    assert rows["unsigned"]["disposition"] == "HOLD"
    assert rows["self-declared-pass"]["disposition"] == "HOLD"
    # The halt cases, read at the gate: a refusal that was honoured is evidence
    # worth keeping and a refusal that was breached is not.
    assert rows["deny-sealed-zero-arrivals"]["disposition"] == "ACCEPT_EVIDENCE_ONLY"
    assert rows["deny-with-arrival"]["disposition"] == "REFUSE"
