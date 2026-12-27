"""Profile dispatch: a receipt says which rule set applies, and the tool reads it.

The failure this file pins: a WIMSE projection receipt carries
receiver_observation where a base /4 receipt carries observed_status. Read as a
base receipt it looks incomplete, and a tool that answers "missing field" has
told the caller nothing about the evidence. It has told them the tool cannot
read the document.

The fixtures are the pinned receipts from the WIMSE interop profile, unchanged,
so the expected verdicts are fixed by the receipts and not by this package.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nti_conformance import cli

FIXTURES = Path(__file__).parent / "fixtures"
KEY = FIXTURES / "WIMSE-EX-01.pub"
EX01 = FIXTURES / "WIMSE-EX-01-execution-observed.json"
WINDOW_OPEN = FIXTURES / "WIMSE-A-zero-arrivals-window-open.json"
SEALED = FIXTURES / "WIMSE-B-zero-arrivals-sealed-submission.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def run(capsys, *argv) -> tuple[int, dict]:
    code = cli.main([*argv, "--json"])
    return code, json.loads(capsys.readouterr().out)


def write(tmp_path: Path, receipt: dict) -> Path:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return path


def test_a_wimse_receipt_is_verified_under_its_own_profile(capsys):
    code, out = run(capsys, "--receipt", str(EX01), "--public-key", str(KEY))
    assert out["profile"] == cli.PROFILE_WIMSE_V1
    assert out["evidence_verdict"] == "PASS"
    assert code == cli.EXIT_VERIFIED
    assert out["undecidable"] == [] and out["failures"] == []


def test_the_top_level_signer_id_answers_the_operator_question(capsys):
    """The projection moves signer_id out of the actor's reach. Reading it from
    action, where the base shape keeps it, would answer 'no operator named'."""
    code, out = run(capsys, "--receipt", str(EX01), "--public-key", str(KEY))
    assert code == cli.EXIT_VERIFIED
    assert out["operator_binding"]["signer_id"] == "org:example-lab"
    assert out["operator_binding"]["same_operator"] is True


def test_zero_arrivals_over_an_open_window_is_inconclusive(capsys):
    code, out = run(capsys, "--receipt", str(WINDOW_OPEN), "--public-key", str(KEY))
    assert out["evidence_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert out["failures"] == []
    assert "not sealed" in out["undecidable"][0]


def test_zero_arrivals_over_a_sealed_submission_fails(capsys):
    """The decision was Allow, so a sealed window with no arrival says the
    permitted action never happened. The same count under a Deny is the halt
    working, which is why the fixture's decision is part of the reading."""
    code, out = run(capsys, "--receipt", str(SEALED), "--public-key", str(KEY))
    assert out["evidence_verdict"] == "FAIL"
    assert out["authority_verdict"] == "FAIL"
    assert code == cli.EXIT_REJECTED
    assert "zero arrivals over a sealed submission" in out["failures"][0]


def test_the_pair_is_distinguished_and_the_exit_follows_the_failure(capsys):
    code, out = run(capsys, "--pair", str(WINDOW_OPEN), str(SEALED), "--public-key", str(KEY))
    assert out["log_matches"] is True
    assert out["contrast"] == {"A": "INCONCLUSIVE", "B": "FAIL", "distinguished": True}
    assert code == cli.EXIT_REJECTED


def test_the_wimse_leaf_is_receiver_observation_not_observed_status():
    """Same content, different name. The two leaf builders disagree, and only
    one of them reproduces the pinned root, so this says which name is read."""
    receipt = load(EX01)
    receipt["observed_status"] = {"a": "member the base shape would read"}
    assert cli.merkle_root(cli.wimse_leaves(receipt)) == receipt["merkle_root"]
    assert cli.merkle_root(cli.v4_leaves(receipt)) != receipt["merkle_root"]


def test_a_base_receipt_forced_through_the_wimse_profile_is_out_of_scope(tmp_path, capsys):
    """The base shape is in scope for this tool, just not for this profile.
    Refusing to answer is the answer, and it is not an error."""
    receipt = load(EX01)
    receipt.pop("profile")
    receipt["observed_status"] = receipt.pop("receiver_observation")
    path = write(tmp_path, receipt)
    code, out = run(
        capsys, "--receipt", str(path), "--public-key", str(KEY), "--profile", cli.PROFILE_WIMSE
    )
    assert out["evidence_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert out["failures"] == []
    assert "Out of scope" in out["undecidable"][0]


def test_the_base_rule_set_can_be_forced_explicitly(tmp_path, capsys):
    """--profile has to work in both directions, or it is a one-way switch that
    makes the base path unreachable by name."""
    receipt = load(EX01)
    receipt.pop("profile")
    receipt["observed_status"] = receipt.pop("receiver_observation")
    path = write(tmp_path, receipt)
    code, out = run(capsys, "--receipt", str(path), "--public-key", str(KEY), "--profile", cli.V4)
    assert out["evidence_verdict"] == "INCONCLUSIVE"  # no signer_id inside action
    assert code == cli.EXIT_INCONCLUSIVE
    assert "signer_id" in out["undecidable"][0]


def test_an_unrecognised_profile_is_refused_rather_than_read_as_base(tmp_path, capsys):
    receipt = load(EX01)
    receipt["profile"] = "nti.wimse.interop/4"
    path = write(tmp_path, receipt)
    code, out = run(capsys, "--receipt", str(path), "--public-key", str(KEY))
    assert out["evidence_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert "refusing to fall back to base rules" in out["undecidable"][0]


def test_a_receipt_with_no_profile_and_no_observed_status_says_so(tmp_path, capsys):
    receipt = load(EX01)
    receipt.pop("profile")
    receipt.pop("receiver_observation")
    path = write(tmp_path, receipt)
    code, out = run(
        capsys, "--receipt", str(path), "--public-key", str(KEY), "--profile", cli.PROFILE_WIMSE
    )
    assert out["evidence_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert "does not say which rule set applies" in out["undecidable"][0]


def test_a_usage_error_is_not_inconclusive(capsys):
    """Exit 2 means the evidence is inconclusive. A malformed invocation must
    not be reportable as the same number, or a gate will confuse the two."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--receipt", str(EX01)])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert cli.EXIT_USAGE != cli.EXIT_INCONCLUSIVE


def test_a_tampered_observation_fails_the_root_and_the_signature(tmp_path, capsys):
    receipt = load(EX01)
    receipt["receiver_observation"]["arrivals"] = 5
    path = write(tmp_path, receipt)
    code, out = run(capsys, "--receipt", str(path), "--public-key", str(KEY))
    assert out["evidence_verdict"] == "FAIL"
    assert code == cli.EXIT_REJECTED
    joined = " ".join(out["failures"])
    assert "merkle root" in joined and "signature" in joined
