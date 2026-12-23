"""Keep the evidence, drop the customer data.

A receipt that stores `{"note": "my card is 4111..."}` is a copy of the customer
record living in a second place, under a different retention rule, readable by
whoever reads the log. The gate still has to bind the decision to the arguments
it was made about, so the full arguments are hashed and only a shape is kept.

Three modes, chosen per deployment:

    hash   (default) the arguments are replaced by a digest, a byte count and
           the sorted names of the top-level fields. Nothing recoverable.
    keep   the paths named in `keep` are stored verbatim, everything else is
           replaced by a digest of that leaf. Structure stays visible.
    off    the arguments are stored as they arrived. Opt in, deliberately.

In every mode the record carries `args_sha256` over the canonical full
arguments, so an auditor can tie this receipt to the tool server's own log
without either side holding the plaintext.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .jsonstrict import canonical_bytes

MAX_DEPTH = 32
MAX_NODES = 20000
# A kept structure of 30k fields would make one receipt line larger than the
# message that produced it; past this size the record falls back to hash mode.
MAX_REDACTED_BYTES = 65536


def digest_of(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def _matches(path: str, keep: tuple[str, ...]) -> bool:
    for entry in keep:
        if entry == path:
            return True
        if entry.endswith(".*") and (path == entry[:-2] or path.startswith(entry[:-1])):
            return True
    return False


class Redactor:
    def __init__(self, mode: str = "hash", keep=(), keys: str = "names") -> None:
        self.mode = mode
        self.keep = tuple(keep)
        self.keys = keys

    @classmethod
    def from_policy(cls, policy: dict) -> "Redactor":
        settings = (policy.get("receipts") or {}).get("redaction") or {}
        return cls(
            mode=settings.get("mode", "hash"),
            keep=settings.get("keep", ()),
            keys=settings.get("keys", "names"),
        )

    def apply(self, args: Any) -> tuple[Any, str]:
        """Return (what goes in the receipt, sha256 of the full canonical arguments)."""
        full = digest_of(args)
        if self.mode == "off":
            return args, full
        if self.mode == "hash":
            redacted = {
                "_redacted": "hash",
                "_sha256": full,
                "_bytes": len(canonical_bytes(args)),
            }
            if self.keys == "names" and isinstance(args, dict):
                redacted["_keys"] = sorted(args)
            return redacted, full
        budget = [MAX_NODES]
        walked = self._walk(args, "", 0, budget)
        if len(canonical_bytes(walked)) > MAX_REDACTED_BYTES:
            return {
                "_redacted": "hash",
                "_sha256": full,
                "_bytes": len(canonical_bytes(args)),
                "_truncated": "kept structure exceeded the size cap",
            }, full
        return walked, full

    def _hash_leaf(self, value: Any) -> dict:
        return {"_sha256": digest_of(value), "_type": _kind(value)}

    def _walk(self, value: Any, path: str, depth: int, budget: list[int]) -> Any:
        budget[0] -= 1
        if depth >= MAX_DEPTH or budget[0] <= 0:
            # A 1 MB document of nested objects must not become a RecursionError in
            # the gate; hashing the subtree keeps the binding and keeps us alive.
            return self._hash_leaf(value)
        if _matches(path, self.keep):
            return value
        if isinstance(value, dict):
            return {key: self._walk(child, f"{path}.{key}".lstrip("."), depth + 1, budget) for key, child in value.items()}
        if isinstance(value, list):
            return [self._walk(child, f"{path}.{index}".lstrip("."), depth + 1, budget) for index, child in enumerate(value)]
        return self._hash_leaf(value)

    def describe(self) -> str:
        if self.mode == "keep":
            return f"keep paths {list(self.keep)}" if self.keep else "keep (no paths: every value hashed)"
        return self.mode
