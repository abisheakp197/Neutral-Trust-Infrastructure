"""The dimension table in the draft and the values the verifier emits.

A specification that lists the answers a verifier may give is only useful if the
verifier gives those answers. This test reads the table out of the draft and
checks it in both directions: nothing the verifier prints is missing from the
table, and every value the table lists is reachable.
"""

import json
import pathlib
import re
import subprocess
import sys

import pytest

from nti_conformance import authorization

ROOT = pathlib.Path(__file__).resolve().parents[3]
DRAFT = ROOT / "docs/ietf/draft-abisheak-nti-receipts-01.md"
VECTORS = ROOT / "interop/authorization-vectors"

ROW = re.compile(r"^\| `(\w+)` \| [^|]+ \| ([a-z_, ]+) \|$", re.MULTILINE)
EMITTED = re.compile(r"^\s+(established|contradicted|not_established|not_applicable) (\w+):", re.MULTILINE)


def documented():
    table = dict(ROW.findall(DRAFT.read_text()))
    assert len(table) == len(authorization.DIMENSIONS), table
    return {name: {v.strip() for v in values.split(",")} for name, values in table.items()}


def run_vector(directory):
    expected = json.loads((directory / "expected.json").read_text())
    completed = subprocess.run(
        [sys.executable, "-m", "nti_conformance.cli", "--receipt", "receipt.json", *expected["args"]],
        cwd=directory,
        capture_output=True,
        text=True,
    )
    return completed.stdout, completed.returncode


def test_the_draft_documents_every_dimension():
    assert set(documented()) == set(authorization.DIMENSIONS)


@pytest.mark.parametrize("directory", sorted(p for p in VECTORS.iterdir() if p.is_dir()))
def test_nothing_printed_is_missing_from_the_table(directory):
    stdout, _ = run_vector(directory)
    table = documented()
    for value, dimension in EMITTED.findall(stdout):
        assert dimension in table, f"{directory.name} printed unknown dimension {dimension!r}"
        assert value in table[dimension], (
            f"{directory.name} printed {dimension}={value}, which the draft does not list"
        )


def test_a_schema_without_a_status_keeps_the_two_answers_it_has():
    """Revisions 2 and 3 have no decision or status, but their bytes were checked.

    Reporting `not_applicable` for integrity and the signature would say the
    verifier did not look, when it looked and answered.
    """
    table = documented()
    report = authorization.evaluate(
        {"schema": "nti.receipt/2"}, integrity="PASS", authority_verdict="PASS"
    )
    assert report.claims["receipt_integrity"].state == "established"
    assert report.claims["signature_validity"].state == "not_established"
    for dimension in (
        "signer_identity",
        "authority_validity",
        "authorization_decision",
        "observed_execution_effect",
        "expected_effect_match",
        "evaluation_time_validity",
    ):
        assert report.claims[dimension].state == "not_applicable"
    for dimension in authorization.DIMENSIONS:
        assert report.claims[dimension].state in table[dimension]


def test_the_effect_dimensions_reach_every_value_the_draft_lists():
    table = documented()
    approved = "sha256:" + "11" * 32
    other = "sha256:" + "22" * 32
    base = {
        "schema": "nti.receipt.pq/5",
        "decision": "Allow",
        "action": {"payload_hash": approved},
        "authority": {"approved_effect_digest": approved},
        "observed_status": {"reason_code": "completed", "response_digest": other},
    }

    def value(receipt):
        report = authorization.evaluate(receipt, integrity="PASS", authority_verdict="PASS")
        return {name: report.claims[name].state for name in
                ("observed_execution_effect", "expected_effect_match")}

    assert value(base) == {
        "observed_execution_effect": "established",
        "expected_effect_match": "established",
    }
    assert value({**base, "observed_status": {}})["observed_execution_effect"] == "not_established"
    assert value({**base, "action": {"payload_hash": other}})["expected_effect_match"] == "contradicted"
    assert value({**base, "authority": {}})["expected_effect_match"] == "not_established"

    reachable = {"observed_execution_effect": set(), "expected_effect_match": set()}
    for receipt in (
        base,
        {**base, "observed_status": {}},
        {**base, "action": {"payload_hash": other}},
        {**base, "authority": {}},
        {"schema": "nti.receipt/2"},
    ):
        for name, v in value(receipt).items():
            reachable[name].add(v)
    for name, values in reachable.items():
        assert values == table[name], f"{name}: reachable {values} != documented {table[name]}"
