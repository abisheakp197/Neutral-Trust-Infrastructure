"""The published vectors, replayed against the implementation that generated them.

A vector file that is not executed is documentation. These tests execute every
case in `interop/three-domain/cases.json` and assert the implementation still
gives the published answer, so a change in behaviour has to change the file on
purpose.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from nti_domain import delegation, receipts, reconciliation, replay, state

VECTORS = Path(__file__).resolve().parents[2] / "interop" / "three-domain" / "cases.json"


@pytest.fixture(scope="module")
def vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_the_vector_file_names_its_schema_and_its_signer(vectors):
    assert vectors["schema"] == "nti.three-domain.vectors/1"
    assert vectors["signer"]["alg"] == "ML-DSA-87"
    assert vectors["signer"]["public_key"]
    assert vectors["signer"]["key_id"].startswith("sha256:")


def test_every_delegation_case_still_gives_its_published_answer(vectors):
    signers = {vectors["signer"]["key_id"]: vectors["signer"]["public_key"]}
    for case in vectors["delegation"]:
        request = case["request"]
        expected = case["expect"]
        try:
            parsed = delegation.parse_checked(case["document"], signers=signers)
        except delegation.DelegationError as exc:
            assert expected["outcome"] == "refuse", case["name"]
            assert expected["why"] in str(exc), f"{case['name']}: {exc}"
            continue
        assert expected["outcome"] != "refuse", f"{case['name']}: parsed a document that should be refused"
        decision = delegation.evaluate(
            parsed,
            delegate=request["delegate"],
            operation=request["operation"],
            now_ms=request["now_ms"],
            effect=request["effect"],
        )
        assert decision.ok == (expected["outcome"] == "allow"), case["name"]
        assert decision.why == expected["why"], case["name"]


def test_every_replay_case_still_gives_its_published_outcome(vectors):
    for case in vectors["receipts"]:
        with state.Database(Path(tempfile.mkdtemp()) / "vectors.db") as database:
            store = state.SqliteReplayStore(database)
            if case["remembered"] is not None:
                store.remember(case["remembered"])
            assert store.check(case["receipt"]).outcome == case["expect"]["replay_outcome"], case["name"]


def test_every_reconciliation_case_still_gives_its_published_state(vectors):
    for case in vectors["reconciliation"]:
        contract = case["contract"]
        claim = case["claim"]
        observation = case["observation"]
        result = reconciliation.compare(
            contracted=contract["units"],
            claimed=claim["units"] if claim else None,
            observed=observation["units"] if observation else None,
            observation_present=observation is not None,
            output_matches=(
                None if observation is None
                else observation["output_digest"] == contract["output_digest"]
            ),
        )
        assert result["state"] == case["expect"]["state"], case["name"]
        if case["expect"]["why"]:
            assert case["expect"]["why"] in result["codes"], case["name"]


def test_the_vector_file_is_canonical(vectors):
    """Generated with sort_keys and a trailing newline, so a diff is a real change."""
    text = VECTORS.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert json.dumps(vectors, indent=2, sort_keys=True) + "\n" == text
