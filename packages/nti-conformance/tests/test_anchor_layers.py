"""Revision 3: the anchor and clearing layers, and the cases that pin them.

Every case in interop/wimse-v3/cases.json is asserted here, so a change to the
verdict rules has to be a change to the table too. The last tests hold the
promise that revisions 1 and 2 and the base profile still answer exactly as they
did before this revision existed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nti_conformance import canonical, cli

ROOT = Path(__file__).resolve().parents[3]
V3 = ROOT / "interop" / "wimse-v3"
KEY = V3 / "keys" / "WIMSE-V3-EX-01.pub"
CASES = json.loads((V3 / "cases.json").read_text())
CASE_NAMES = sorted(name for name in CASES if not name.startswith("_"))


def _argv(receipt: Path, case: dict) -> list[str]:
    argv = ["--receipt", str(receipt), "--public-key", str(KEY), "--json"]
    if case.get("mode"):
        argv += ["--mode", case["mode"]]
    if case.get("trust_store"):
        argv += ["--trust-store", str(V3 / case["trust_store"])]
    if case.get("state"):
        argv += ["--anchor-state", str(V3 / case["state"])]
    return argv


@pytest.mark.parametrize("name", CASE_NAMES)
def test_pinned_case(name, capsys):
    case = CASES[name]
    code = cli.main(_argv(V3 / case["receipt"], case))
    payload = json.loads(capsys.readouterr().out)

    assert code == case["exit"], payload
    assert payload["integrity_verdict"] == case["integrity_verdict"]
    assert payload["authority_verdict"] == case["authority_verdict"]
    assert payload["anchor_verdict"] == case["anchor_verdict"]
    assert payload["clearing_verdict"] == case["clearing_verdict"]
    assert payload["final_verdict"] == case["final_verdict"]
    assert payload["exit_code"] == case["exit"]


def test_the_anchor_slot_cannot_be_dropped(capsys):
    """Removing the anchor key is not a quiet downgrade to a five-slot root."""
    receipt = json.loads((V3 / "receipts" / "receipt-v3-clean.json").read_text())
    del receipt["anchor"]
    path = V3 / "receipts" / "tmp-no-anchor-key.json"
    path.write_text(json.dumps(receipt))
    try:
        code = cli.main(
            ["--receipt", str(path), "--public-key", str(KEY), "--json", "--mode", "high-assurance",
             "--trust-store", str(V3 / "policy" / "trust-store.json")]
        )
        payload = json.loads(capsys.readouterr().out)
    finally:
        path.unlink()

    assert code == cli.EXIT_INCONCLUSIVE
    assert payload["integrity_verdict"] == "INCONCLUSIVE"
    assert any("anchor" in item for item in payload["integrity"]["undecidable"])


def test_a_revision_two_receipt_has_no_anchor_layer(capsys):
    path = ROOT / "packages" / "nti-conformance" / "tests" / "fixtures" / "WIMSE-EX-01-execution-observed.json"
    key = ROOT / "packages" / "nti-conformance" / "tests" / "fixtures" / "WIMSE-EX-01.pub"
    code = cli.main(["--receipt", str(path), "--public-key", str(key), "--json"])
    payload = json.loads(capsys.readouterr().out)

    assert code == 0
    assert "anchor_verdict" not in payload
    assert "clearing_verdict" not in payload


def test_high_assurance_without_a_policy_is_a_usage_error(capsys):
    code = cli.main(
        [
            "--receipt",
            str(V3 / "receipts" / "receipt-v3-clean.json"),
            "--public-key",
            str(KEY),
            "--mode",
            "high-assurance",
        ]
    )

    assert code == cli.EXIT_USAGE
    assert "needs --trust-store" in capsys.readouterr().err


def test_a_policy_file_with_the_wrong_schema_is_a_usage_error(tmp_path, capsys):
    wrong = tmp_path / "trust-store.json"
    wrong.write_text(json.dumps({"schema": "something/else", "accepted": []}))

    code = cli.main(
        [
            "--receipt",
            str(V3 / "receipts" / "receipt-v3-clean.json"),
            "--public-key",
            str(KEY),
            "--mode",
            "high-assurance",
            "--trust-store",
            str(wrong),
        ]
    )

    assert code == cli.EXIT_USAGE
    assert "expected" in capsys.readouterr().err


def test_inclusion_rejects_a_path_from_another_leaf():
    leaves = [f"{index:064x}" for index in range(4)]
    head = canonical.merkle_root(leaves)
    path = canonical.inclusion_path(leaves, 3)

    assert canonical.verify_inclusion(leaves[3], 3, 4, path, head)
    assert not canonical.verify_inclusion(leaves[3], 3, 4, canonical.inclusion_path(leaves, 2), head)
    assert not canonical.verify_inclusion(leaves[2], 2, 4, path, head)
    assert not canonical.verify_inclusion(leaves[3], 3, 4, path[:-1], head)


def test_an_odd_leaf_is_promoted_not_duplicated():
    leaves = [f"{index:064x}" for index in range(5)]
    path = canonical.inclusion_path(leaves, 4)

    assert canonical.verify_inclusion(leaves[4], 4, 5, path, canonical.merkle_root(leaves))
    # Leaf 4 is promoted twice before it gains a sibling, so its path is one hash.
    assert len(path) == 1


def test_revisions_one_two_and_the_base_profile_are_unchanged():
    fixtures = ROOT / "packages" / "nti-conformance" / "tests" / "fixtures"
    wimse_key = fixtures / "WIMSE-EX-01.pub"
    expected_v1 = {
        "WIMSE-EX-01-execution-observed.json": 0,
        "WIMSE-A-zero-arrivals-window-open.json": 2,
        "WIMSE-B-zero-arrivals-sealed-submission.json": 1,
    }
    for name, code in expected_v1.items():
        assert cli.main(["--receipt", str(fixtures / name), "--public-key", str(wimse_key)]) == code

    amep = ROOT / "interop" / "amep"
    for name in ("receipt-never-attempted", "receipt-revoked", "receipt-same-operator", "receipt-unknown"):
        assert (
            cli.main(
                [
                    "--receipt",
                    str(amep / "receipts" / f"{name}.json"),
                    "--public-key",
                    str(amep / "keys" / f"{name}.pub"),
                ]
            )
            == 0
        )
