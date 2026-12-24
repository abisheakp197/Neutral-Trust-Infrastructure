"""Replay the /7 authorization vectors through the verifier.

Each directory states the verdict, the exit code, the authorized-execution answer
and the state of every dimension that case exists to demonstrate. This file only
asks, and reports the disagreement with the case's own reason attached, so a
failure reads as "this rule changed" rather than "a number moved".

The suite has to contain cases that are wrong, cases that are unanswerable, and
cases where the receiver's rule differs from the sender's. A suite of receipts
that all pass cannot tell a verifier from a program that prints PASS.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nti_conformance import cli

VECTORS = Path(__file__).resolve().parents[3] / "interop" / "authorization-v7-vectors"

CASES = sorted(
    path for path in VECTORS.iterdir() if path.is_dir() and (path / "expected.json").is_file()
)

# Files the vector names on its own command line, resolved relative to the case.
LOCAL_FILES = {
    "keyring.json",
    "policy.json",
    "admission.json",
    "authority-state.json",
    "authorizer.pub",
    "receipt.pub",
}


def run(case: Path, capsys) -> tuple[int, dict]:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    args = ["--receipt", str(case / "receipt.json"), "--public-key", str(case / "receipt.pub"), "--json"]
    # A vector names its own files by bare name; any argument that is a file in
    # the case directory is resolved, so a case can carry as many statements as
    # it needs without this list being maintained.
    args += [
        str(case / item) if item in LOCAL_FILES or (case / item).is_file() else item
        for item in expected["args"]
    ]
    code = cli.main(args)
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    return code, out


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_vector(case: Path, capsys) -> None:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    why = (case / "why.txt").read_text(encoding="utf-8").strip() if (case / "why.txt").is_file() else ""
    code, out = run(case, capsys)
    claims = out["claims"]

    assert out["final_verdict"] == expected["verdict"], (
        f"{case.name}: expected {expected['verdict']}, got {out['final_verdict']}. "
        f"case: {why}\nfailures={out['failures']}\nundecidable={out['undecidable']}"
    )
    assert code == expected["exit"], f"{case.name}: exit {code}, expected {expected['exit']}"
    assert claims["authorized_execution"] == expected["authorized_execution"], (
        f"{case.name}: authorized execution is {claims['authorized_execution']}, "
        f"expected {expected['authorized_execution']}. case: {why}"
    )
    for dimension, state in expected.get("dimensions", {}).items():
        actual = claims["dimensions"][dimension]["state"]
        assert actual == state, (
            f"{case.name}: {dimension} is {actual}, expected {state}. "
            f"basis: {claims['dimensions'][dimension]['basis']}"
        )
    assert claims["rule_set"] == list(_thirteen()), "a /7 receipt must be judged on all thirteen"


def _thirteen() -> tuple[str, ...]:
    from nti_conformance.authorization import DIMENSIONS_V7

    return DIMENSIONS_V7


def test_every_case_states_why_it_exists() -> None:
    for case in CASES:
        why = (case / "why.txt").read_text(encoding="utf-8").strip()
        assert why, case.name


def test_the_manifest_matches_the_directories() -> None:
    manifest = json.loads((VECTORS / "MANIFEST.json").read_text(encoding="utf-8"))
    named = {entry["name"] for entry in manifest["cases"]}
    on_disk = {case.name for case in CASES}
    assert named == on_disk, f"manifest only: {sorted(named - on_disk)}, disk only: {sorted(on_disk - named)}"


def test_the_suite_contains_each_kind_of_answer() -> None:
    """A suite with no failures cannot tell a verifier from a rubber stamp."""
    verdicts = {
        json.loads((case / "expected.json").read_text(encoding="utf-8"))["verdict"] for case in CASES
    }
    assert {"PASS", "FAIL", "INCONCLUSIVE"} <= verdicts, verdicts
