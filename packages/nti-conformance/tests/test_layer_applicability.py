"""What a layer says when it was not asked, and when it was asked and did not answer.

The finding this file pins, reported against an independent baseline: a receipt
that poses no authority question at all was reporting `authority_verdict: PASS`.
Two different things were collapsed into one word:

* "I checked the authority question and found nothing wrong" -- PASS;
* "this receipt asks no authority question" -- nothing was checked.

A reader cannot tell those apart from the receipt, and a receiver that gates on
the word cannot either. The layer now has its own answer for the second
(`NOT APPLICABLE`), ranked with PASS in the overall aggregation: a question
nobody asked neither raises nor lowers the answer.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
UIBC = ROOT / "interop" / "uibc-eight"
V2 = Path(__file__).parent / "fixtures" / "v2"
VICTIM = UIBC / "keys" / "VICTIM.pub"
V2_KEY = V2 / "WIMSE-V2-EX-01.pub"

LAYER_WORDS = {
    cli.PASS,
    cli.FAIL,
    cli.INCONCLUSIVE,
    cli.NOT_EVALUATED,
    cli.NOT_APPLICABLE,
}


def run(capsys, receipt: Path, key: Path, *extra) -> tuple[int, dict]:
    code = cli.main(["--receipt", str(receipt), "--public-key", str(key), *extra, "--json"])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    "receipt,key",
    [
        (V2 / "receipt-v2-clean.json", V2_KEY),
        (V2 / "receipt-v2-no-source-version.json", V2_KEY),
    ],
)
def test_a_posed_question_is_never_reported_as_not_applicable(receipt, key, capsys):
    """A WIMSE projection always asks the authority question, even when the answer is a gap."""
    _, out = run(capsys, receipt, key)
    assert out["authority_applicable"] is True
    assert out["authority_verdict"] in {cli.PASS, cli.INCONCLUSIVE, cli.FAIL}


def test_a_receipt_that_asks_nothing_reports_not_applicable(capsys):
    """self-declared-pass carries no observation block, so nothing is asked of the layer."""
    _, out = run(capsys, UIBC / "receipts" / "self-declared.json", VICTIM)
    assert out["authority_applicable"] is False
    assert out["authority_evaluated"] is False
    assert out["authority_verdict"] == cli.NOT_APPLICABLE
    assert out["authority_verdict"] != cli.PASS
    # The overall answer is unchanged by the label: the receipt is still INCONCLUSIVE,
    # and still for the integrity reason rather than an authority one.
    assert out["final_verdict"] == cli.INCONCLUSIVE
    assert out["reasons"] == [cli.NOT_EVALUABLE]


def test_a_reached_layer_that_did_not_answer_reports_not_evaluated(capsys):
    """edited-after-sealing asks the question, and an integrity failure stops before it."""
    code, out = run(capsys, UIBC / "receipts" / "edited.json", VICTIM)
    assert out["authority_applicable"] is True
    assert out["authority_evaluated"] is False
    assert out["authority_verdict"] == cli.NOT_EVALUATED
    assert out["authority_verdict"] != cli.PASS
    assert out["final_verdict"] == cli.FAIL
    assert code == cli.EXIT_REJECTED


def test_an_answered_layer_passes_only_when_it_was_answered(capsys):
    code, out = run(capsys, UIBC / "receipts" / "clean.json", VICTIM)
    assert out["authority_applicable"] is True
    assert out["authority_evaluated"] is True
    assert out["authority_verdict"] == cli.PASS
    assert out["final_verdict"] == cli.PASS
    assert code == cli.EXIT_VERIFIED


def test_every_layer_answer_is_one_of_the_five_words(capsys):
    """The vocabulary is closed: a report cannot invent a sixth word later."""
    for receipt in sorted((UIBC / "receipts").glob("*.json")):
        _, out = run(capsys, receipt, VICTIM)
        assert out["authority_verdict"] in LAYER_WORDS, receipt.name
        assert out["integrity_verdict"] in LAYER_WORDS, receipt.name
        assert out["final_verdict"] in {cli.PASS, cli.INCONCLUSIVE, cli.FAIL}


def test_not_applicable_does_not_raise_the_overall_verdict():
    """Aggregation, in one place: an unasked layer changes nothing, an unasked-and-reached one does."""
    assert cli.overall(cli.PASS, cli.NOT_APPLICABLE) == cli.PASS
    assert cli.overall(cli.PASS, cli.NOT_EVALUATED) == cli.INCONCLUSIVE
    assert cli.overall(cli.INCONCLUSIVE, cli.NOT_APPLICABLE) == cli.INCONCLUSIVE
    assert cli.overall(cli.FAIL, cli.NOT_APPLICABLE) == cli.FAIL
    assert cli.overall(cli.FAIL, cli.NOT_EVALUATED) == cli.FAIL
    # Two inapplicable layers are still not a pass on their own: `overall` is only
    # ever called with the layers the receipt actually has.
    assert cli.overall(cli.NOT_APPLICABLE, cli.NOT_APPLICABLE) == cli.PASS

