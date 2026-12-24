"""The recorded matrix must be what the current code prints.

`results-source-0.6.0.json` is evidence handed to a participant, so it cannot be
allowed to drift from the verifier. This replays every case and compares the
recorded `observed` block with a fresh run. Verdicts and exit codes are compared
too: a change that only alters an explanation is still a change to what the file
claims the tool said.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDED = HERE / "results-source-0.6.0.json"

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
