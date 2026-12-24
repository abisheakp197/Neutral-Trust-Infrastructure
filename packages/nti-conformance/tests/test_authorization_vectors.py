"""Replay the authorization vectors through the verifier.

Each directory states what the verifier must answer, and this file only asks.
The vectors are committed, so this test needs no keys beyond the public ones in
the directories, and no library beyond the verifier.

The cases are deliberately not all "PASS": a suite that only contains receipts
that verify cannot tell a verifier from a program that prints PASS.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nti_conformance import cli

VECTORS = Path(__file__).resolve().parents[3] / "interop" / "authorization-vectors"

CASES = sorted(
    path for path in VECTORS.iterdir() if path.is_dir() and (path / "expected.json").is_file()
)


def run(case: Path, capsys) -> tuple[int, dict]:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    args = ["--receipt", str(case / "receipt.json"), "--public-key", str(case / "receipt.pub"), "--json"]
    args += [str(case / item) if item in ("authorizer.pub", "authority-state.json") else item
             for item in expected["args"]]
    code = cli.main(args)
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    return code, out


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_vector(case: Path, capsys) -> None:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    code, out = run(case, capsys)
    assert out["final_verdict"] == expected["verdict"], (
        f"{case.name}: expected {expected['verdict']}, got {out['final_verdict']}. "
        f"failures={out['failures']} undecidable={out['undecidable']}"
    )
    assert code == expected["exit"]
    assert out["claims"]["authorized_execution"] == expected["authorized_execution"], (
        f"{case.name}: authorized execution is {out['claims']['authorized_execution']}"
    )


def test_every_case_has_a_stated_reason() -> None:
    manifest = json.loads((VECTORS / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["cases"]
    for entry in manifest["cases"]:
        assert entry["why"].strip(), entry["name"]


def test_the_manifest_matches_the_directories() -> None:
    manifest = json.loads((VECTORS / "MANIFEST.json").read_text(encoding="utf-8"))
    named = {entry["name"] for entry in manifest["cases"]}
    present = {case.name for case in CASES}
    assert named == present


def test_a_contradiction_is_a_failure_even_without_the_strict_flag(capsys) -> None:
    """The authority naming one effect and the receipt committing to another is
    the receipt contradicting itself, so it must not need a flag to be caught."""
    case = VECTORS / "05-expected-effect-mismatch"
    code, out = run(case, capsys)
    assert out["final_verdict"] == "FAIL"
    assert code == 1
    assert any("approved_effect_digest" in item for item in out["failures"])


def test_the_strict_flag_is_what_makes_the_verdict_answer_the_question(capsys) -> None:
    """Same bytes, two questions. Without the flag the answer is about the bytes;
    with it the answer is about authorization, and a gap becomes INCONCLUSIVE."""
    plain = VECTORS / "04-missing-authorization-reference"
    strict = VECTORS / "04b-missing-authorization-reference-required"
    plain_code, plain_out = run(plain, capsys)
    strict_code, strict_out = run(strict, capsys)
    assert plain_out["schema"] == strict_out["schema"] == "nti.receipt.pq/4"
    assert plain_code == 0 and plain_out["final_verdict"] == "PASS"
    assert strict_code == 2 and strict_out["final_verdict"] == "INCONCLUSIVE"
    assert strict_out["requires_authorized_execution"] is True


def test_ed25519_under_a_post_quantum_schema_is_refused(capsys) -> None:
    case = VECTORS / "13-classical-signature-under-pq-schema"
    code, out = run(case, capsys)
    assert code == 1
    assert any("not admitted by nti.receipt.pq/4" in item for item in out["failures"])
