"""Strict JSON for everything the proxy reads: policy, requests, receipt log.

`json.loads` keeps the last of two duplicate keys and drops the first silently.
For a gate that is a whole class of bypass: `{"method":"tools/list","method":
"tools/call"}` is two different messages depending on the reader, and a receipt
line with `"decision":"Allow"` twice has two meanings depending on who parses it.
This module refuses to pick one.
"""

from __future__ import annotations

import json


class DuplicateKeyError(ValueError):
    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(f'duplicate_key: JSON object repeats the key "{key}"')


def _reject_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise DuplicateKeyError(key)
        seen[key] = value
    return seen


def loads_strict(text: str):
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)


def canonical_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
