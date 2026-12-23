"""Canonicalisation and Merkle primitives, shared by the verifier and the anchor checks.

The tree is RFC 6962 in shape (ordered leaves, odd node promoted unchanged, never
duplicated) with this project's domain prefixes. `inclusion_path` and
`verify_inclusion` are two halves of one rule: the path a log publishes is the
list of siblings a reader needs, and the verifier walks the same level structure
to rebuild the head. Neither half may assume the other's shape.
"""

from __future__ import annotations

import hashlib
import json

LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"


def canonical_bytes(value) -> bytes:
    """UTF-8 JSON with sorted keys and no whitespace: what gets signed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class DuplicateKeyError(ValueError):
    """A JSON object repeated a key, so two readers can disagree about its value.

    `json.loads` keeps the last duplicate and silently drops the first, which
    turns `{"decision":"Deny","decision":"Allow"}` into Allow for anything that
    parses it. A reader that keeps the first sees Deny. One file, two readings,
    and the verifier would report PASS on the reading its attacker chose.
    """

    def __init__(self, key: str, what: str | None = None) -> None:
        self.key = key
        prefix = f"{what}: " if what else ""
        super().__init__(f'{prefix}duplicate_key: JSON object repeats the key "{key}"')


def _reject_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise DuplicateKeyError(key)
        seen[key] = value
    return seen


def loads_strict(text: str):
    """Parse JSON, refusing duplicate keys instead of keeping the last one.

    Every verifier input goes through this: a receipt that reads differently to
    different parsers is not evidence, it is an argument.
    """
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(pk: bytes) -> str:
    """The identifier a receipt carries for a key: sha256 over the public bytes."""
    return "sha256:" + sha256_hex(pk)


def leaf_digest(leaf_hex: str) -> bytes:
    return hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(leaf_hex)).digest()


def node_digest(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX.encode() + left + right).digest()


def levels_of(leaves: list[str]) -> list[list[bytes]]:
    """Level 0 is the prefixed leaf hashes; each level above pairs and promotes."""
    level = [leaf_digest(leaf) for leaf in leaves]
    levels = [level]
    while len(level) > 1:
        nxt = [node_digest(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        levels.append(nxt)
        level = nxt
    return levels


def merkle_root(leaves: list[str]) -> str:
    return levels_of(leaves)[-1][0].hex()


def inclusion_path(leaves: list[str], index: int) -> list[str]:
    """Sibling hashes from the leaf up, skipping levels where the node is promoted."""
    levels = levels_of(leaves)
    path: list[str] = []
    i = index
    for level in levels[:-1]:
        if i % 2 == 1:
            path.append(level[i - 1].hex())
        elif i + 1 < len(level):
            path.append(level[i + 1].hex())
        i //= 2
    return path


def verify_inclusion(leaf_hex: str, index: int, tree_size: int, path: list[str], root_hex: str) -> bool:
    """Rebuild the head from one leaf and its path.

    A promoted node has no sibling at its level, so the path skips that level.
    Consuming one path entry per level would silently accept a path built for a
    different tree shape, which is the failure mode worth refusing.
    """
    if not isinstance(index, int) or index < 0 or index >= tree_size:
        return False
    if not isinstance(path, list) or not all(isinstance(item, str) for item in path):
        return False
    node = leaf_digest(leaf_hex)
    i, n = index, tree_size
    remaining = list(path)
    while n > 1:
        if i % 2 == 1:
            if not remaining:
                return False
            node = node_digest(bytes.fromhex(remaining.pop(0)), node)
        elif i + 1 < n:
            if not remaining:
                return False
            node = node_digest(node, bytes.fromhex(remaining.pop(0)))
        i //= 2
        n = (n + 1) // 2
    return not remaining and node.hex() == root_hex
