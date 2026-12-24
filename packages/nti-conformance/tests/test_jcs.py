"""RFC 8785 against the oracle, and against NTI's own canonical form.

The expected values in `interop/jcs-vectors/vectors.json` were produced by the
`jcs` package (PyPI), not by this implementation. When that package is importable
the test also compares live, so a change to either side shows up as a diff rather
than as two copies of the same assumption agreeing with each other.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from nti_conformance import cli, jcs
from nti_conformance.canonical import canonical_bytes

VECTORS = Path(__file__).resolve().parents[3] / "interop" / "jcs-vectors" / "vectors.json"


def load() -> dict:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", load()["cases"], ids=[case["name"] for case in load()["cases"]])
def test_matches_the_recorded_oracle_output(case) -> None:
    # The vector carries the document text, not just a parsed object: a value
    # re-serialised before it reaches the implementation would turn `2.0` into
    # `2` and the case would pass without testing anything.
    document = json.loads(case["json"])
    assert jcs.canonicalize(document).decode("utf-8") == case["expected"]


@pytest.mark.parametrize("case", load()["refused"], ids=[case["name"] for case in load()["refused"]])
def test_refuses_what_the_oracle_refuses(case) -> None:
    document = json.loads(case["json"])
    with pytest.raises(jcs.NotJCS):
        jcs.canonicalize(document)


@pytest.mark.parametrize("case", load()["refused"], ids=[case["name"] for case in load()["refused"]])
def test_the_oracle_refuses_the_same_documents(case) -> None:
    oracle = pytest.importorskip(
        "jcs", reason="the `jcs` package is the oracle; install it to run the live comparison"
    )
    with pytest.raises(Exception):
        oracle.canonicalize(json.loads(case["json"]))


@pytest.mark.parametrize("case", load()["cases"], ids=[case["name"] for case in load()["cases"]])
def test_matches_the_oracle_live(case) -> None:
    oracle = pytest.importorskip(
        "jcs", reason="the `jcs` package is the oracle; install it to run the live comparison"
    )
    document = json.loads(case["json"])
    assert jcs.canonicalize(document) == oracle.canonicalize(document)


@pytest.mark.parametrize(
    "value,expected",
    [
        (0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (100.0, "100"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1.5e-7, "1.5e-7"),
        (-1.5, "-1.5"),
        (5e-324, "5e-324"),
        (2**53, "9007199254740992"),
    ],
)
def test_number_serialisation(value, expected) -> None:
    assert jcs.format_number(value) == expected


def test_keys_sort_by_utf16_code_unit_not_code_point() -> None:
    """U+1F600 is above U+E000 as a code point and below it as a surrogate pair."""
    document = {"\U0001f600": 1, "\ue000": 2}
    assert jcs.dumps(document) == '{"\U0001f600":1,"\ue000":2}'
    # NTI's own form sorts by code point, so it disagrees here. That is the
    # difference, stated rather than hidden.
    assert canonical_bytes(document) != jcs.canonicalize(document)


def test_nti_and_jcs_differ_on_a_float_and_agree_on_integers() -> None:
    assert canonical_bytes({"protocol_version": 2}) == jcs.canonicalize({"protocol_version": 2})
    assert canonical_bytes({"protocol_version": 2.0}) != jcs.canonicalize({"protocol_version": 2.0})
    assert jcs.canonicalize({"protocol_version": 2.0}) == b'{"protocol_version":2}'


@pytest.mark.parametrize("value", [2**53 + 1, -(2**53 + 1), 10**23, 10**400])
def test_integers_a_double_cannot_hold_are_refused(value) -> None:
    """RFC 8785 canonicalises the double, so writing the exact digits would lie.

    A reader parses back the nearest double, computes different bytes, and
    reports a signature that is fine as invalid. Refusing says "cannot
    canonicalise", which is a different and true statement.
    """
    with pytest.raises(jcs.NotJCS):
        jcs.canonicalize({"x": value})


@pytest.mark.parametrize(
    "value,expected",
    [(2**53, "9007199254740992"), (2**53 + 2, "9007199254740994"), (2**53 - 1, "9007199254740991")],
)
def test_integers_a_double_holds_exactly_are_written(value, expected) -> None:
    assert jcs.format_number(value) == expected


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_non_finite_numbers_are_refused(value) -> None:
    with pytest.raises(jcs.NotJCS):
        jcs.canonicalize({"x": value})


def test_lone_surrogates_are_refused() -> None:
    with pytest.raises(jcs.NotJCS):
        jcs.canonicalize({"x": "\ud800"})


def test_non_string_keys_are_refused() -> None:
    with pytest.raises(jcs.NotJCS):
        jcs.canonicalize({1: "a"})


def test_the_cli_prints_both_forms(tmp_path, capsys) -> None:
    document = {"b": 1.0, "a": {"z": None}}
    path = tmp_path / "document.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert cli.main(["--canonical", str(path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out.strip())
    assert out["identical"] is False
    assert bytes.fromhex(out["jcs_canonical_hex"]) == jcs.canonicalize(document)
    assert bytes.fromhex(out["nti_canonical_hex"]) == canonical_bytes(document)
