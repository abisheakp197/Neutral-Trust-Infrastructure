"""A file with the same key twice reads differently to different parsers.

`json.loads` keeps the last duplicate. A reader that keeps the first sees the
other value. For a verifier this is worse than a malformed file, because the
file still parses: `{"decision":"Deny","decision":"Allow"}` becomes Allow, the
signature matches body Allow, and the verdict is PASS on a decision the
author of the file chose to hide in position one.
"""

from __future__ import annotations

import pytest

from nti_conformance.canonical import DuplicateKeyError, loads_strict


def test_a_clean_document_parses():
    assert loads_strict('{"a": 1, "b": {"c": 2}}') == {"a": 1, "b": {"c": 2}}


def test_json_loads_would_keep_the_last_duplicate():
    """The behaviour being defended against, stated as a test so it is not folklore."""
    import json

    assert json.loads('{"decision": "Deny", "decision": "Allow"}') == {"decision": "Allow"}


def test_a_duplicate_at_the_top_level_is_refused():
    with pytest.raises(DuplicateKeyError) as raised:
        loads_strict('{"decision": "Deny", "decision": "Allow"}')
    assert raised.value.key == "decision"
    assert "duplicate_key" in str(raised.value)
    assert '"decision"' in str(raised.value)


def test_a_duplicate_inside_a_nested_object_is_refused():
    with pytest.raises(DuplicateKeyError) as raised:
        loads_strict('{"action": {"actor": "a", "actor": "b"}}')
    assert raised.value.key == "actor"


def test_a_duplicate_inside_an_array_element_is_refused():
    with pytest.raises(DuplicateKeyError) as raised:
        loads_strict('[{"log_id": "one", "log_id": "two"}]')
    assert raised.value.key == "log_id"
