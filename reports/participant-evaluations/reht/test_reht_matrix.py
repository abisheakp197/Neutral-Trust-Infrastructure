"""The recorded matrix must be what the current code prints.

`results-source-0.6.0.json` is evidence handed to a participant at that version
and is left as it was delivered. `results-source-2026-12-26.json` is the same
matrix recorded from the current tree, and that is the file this test holds to
the code. This replays every case and compares the recorded `observed` block with
a fresh run. Verdicts and exit codes are compared too: a change that only alters
an explanation is still a change to what the file claims the tool said.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDED = HERE / "results-source-2026-12-26.json"

CASES = json.loads(RECORDED.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["case"] for case in CASES])
def test_the_recorded_output_is_what_the_verifier_prints(case: dict) -> None:
    receipt = HERE / case["receipt"]
    if case["receipt"].startswith("generated/"):
        key = HERE / "generated" / "no-payload-hash.pub"
    else:
        key = ROOT / "interop" / "external" / "njal-2026-12" / "vectors" / "keys" / "NJAL-EX-01.pub"
    completed = subprocess.run(
        [sys.executable, "-m", "nti_conformance.cli", "--receipt", str(receipt),
         "--public-key", str(key), *case["extra_args"]],
        capture_output=True, text=True, cwd=ROOT,
    )
    observed = case["observed"]
    assert completed.returncode == observed["exit"], "exit code changed"
    assert completed.stdout == observed["stdout"], "the printed report changed"
    assert completed.stderr.strip() == observed["stderr"], "stderr changed"


def test_json_records_that_the_authorization_comparison_was_skipped() -> None:
    """A top-level PASS is not a claim that the effect was authorised.

    The c2 fixture carries no authority object and the caller supplies no
    authoriser-bound digest. The current-tree JSON must say both that authorized
    execution is not established and that the effect comparison was skipped.
    """
    receipt = HERE / "inputs/njal-c2-signed-over-mutation.json"
    key = ROOT / "interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "nti_conformance.cli",
            "--receipt",
            str(receipt),
            "--public-key",
            str(key),
            "--json",
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["final_verdict"] == "PASS"
    assert report["integrity_verdict"] == "PASS"
    assert report["authority_verdict"] == "PASS"
    assert report["claims"]["authorized_execution"] == "not_established"
    assert report["authorization_status"] == "not_established"
    assert report["authorization_comparison"] == "skipped"
    assert "no authority object" in report["authorization_comparison_basis"]
    assert report["requires_authorized_execution"] is False
