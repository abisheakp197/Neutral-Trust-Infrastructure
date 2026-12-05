"""The vectors must not contradict the invariants they are published with.

Chris Hopley found RV-5 sitting outside the first invariant: a carried status is
unknown without any lookup. The check below is what would have caught it.
"""

from __future__ import annotations

import json
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[2] / "conformance" / "aae-revocation" / "vectors.json"


def _vectors():
    return json.loads(VECTORS.read_text())["vectors"]


def test_ids_are_unique():
    ids = [vector["id"] for vector in _vectors()]
    assert len(ids) == len(set(ids))


def test_established_status_is_null_exactly_when_no_lookup_ran():
    for vector in _vectors():
        lookup = vector["lookup"]
        if vector.get("conformance") == "non-conforming":
            continue
        if lookup["provenance"] != "established":
            continue
        assert (lookup["observed_status"] is None) == (not lookup["attempted"]), vector["id"]


def test_not_attempted_is_never_reported_as_attempted():
    for vector in _vectors():
        lookup = vector["lookup"]
        if lookup["status_source"] == "not_attempted":
            assert not lookup["attempted"], vector["id"]


def test_the_two_axes_vary_independently():
    vectors = _vectors()
    shapes = {(v["lookup"]["attempted"], v["reported"]["mode"]) for v in vectors}
    assert (False, "decision_only") in shapes, "AAE 6.1 emits one verdict, so this shape must exist"
    assert (True, "status_and_decision") in shapes


def test_the_non_conforming_row_is_present_and_names_its_run():
    negatives = [v for v in _vectors() if v.get("conformance") == "non-conforming"]
    assert negatives, "a row reporting a check it did not perform must stay in the set as a negative"
    for vector in negatives:
        assert vector["lookup"]["status_source"] == "none"
        assert vector["lookup"]["attempted"] is True
        assert vector["observed_in"]["row"] == "AR-2a"
