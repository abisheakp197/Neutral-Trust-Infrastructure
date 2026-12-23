"""Prove one argument, reveal nothing else.

A receipt that stores `sha256(arguments)` binds the decision to the call, but an
auditor can only use that hash to confirm arguments they already hold in full.
That is the wrong shape for the cases this gate exists for: a support tool holds
a `ticket_id` and a customer record in the same call, and the auditor needs the
one and not the other.

So the arguments are also committed to one leaf per field. The receipt carries
only the root, inside the signed body. Anyone who still holds the arguments (the
tool server, the customer, the operator) can later produce a bundle that reveals
the fields they choose and the sibling hashes that place those fields under the
same root. A verifier recomputes the root: same root, same call, and every field
not in the bundle stays hidden.

    sha256(leaf)  = H(leaf_prefix || canonical({"path": path, "value": value}))
    sha256(node)  = H(node_prefix || left || right)

The same RFC 6962 shape the receipt Merkle tree uses: leaves in path order, an
odd node promoted unchanged rather than duplicated, so a tree of five fields
cannot be confused with a tree of eight.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .jsonstrict import canonical_bytes

LEAF_PREFIX = "nti-args-leaf-v1:"
NODE_PREFIX = "nti-args-node-v1:"
BUNDLE_VERSION = 1
MAX_FIELDS = 4096


def _sha256(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.digest()


def _escape(segment: str) -> str:
    return segment.replace("\\", "\\\\").replace(".", "\\.").replace("[", "\\[").replace("]", "\\]")


def render(segments) -> str:
    """The human-readable name of a leaf: `items[0].sku`, `a\\.b` for a dotted key.

    The name is derived from the segments, never parsed back into them, so a key
    containing dots or brackets cannot be made to look like a nested path.
    """
    parts: list[str] = []
    for segment in segments:
        if isinstance(segment, int):
            if parts:
                parts[-1] += f"[{segment}]"
            else:
                parts.append(f"[{segment}]")
        else:
            parts.append(_escape(segment))
    return ".".join(parts)


def leaf_paths(value: Any, prefix=()) -> list[tuple[tuple, str, Any]]:
    """Every leaf of the argument document, as (segments, name, value).

    Arrays use their index as a segment, so `items[0].sku` names one field and
    not the whole array. Values that are not containers are leaves, which
    includes null and the empty string: a missing key and a null value must not
    hash the same, and they do not, because the segments are inside the leaf.
    """
    prefix = tuple(prefix)
    leaves: list[tuple[tuple, str, Any]] = []
    if isinstance(value, dict) and value:
        for key in sorted(value):
            leaves.extend(leaf_paths(value[key], prefix + (str(key),)))
    elif isinstance(value, list) and value:
        for index, item in enumerate(value):
            leaves.extend(leaf_paths(item, prefix + (index,)))
    else:
        leaves.append((prefix, render(prefix) if prefix else "", value))
    return leaves


def leaf_digest(segments, value: Any) -> bytes:
    return _sha256(LEAF_PREFIX.encode(), canonical_bytes({"segments": list(segments), "value": value}))


def _node_digest(left: bytes, right: bytes) -> bytes:
    return _sha256(NODE_PREFIX.encode(), left, right)


def levels(leaves: list[bytes]) -> list[list[bytes]]:
    if not leaves:
        raise ValueError("a tree with no leaves has no root")
    tree = [list(leaves)]
    while len(tree[-1]) > 1:
        level = tree[-1]
        next_level = [_node_digest(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2 == 1:
            next_level.append(level[-1])
        tree.append(next_level)
    return tree


def field_root(args: Any) -> str:
    """The root a receipt carries, or None-equivalent failure for empty input."""
    leaves = [leaf_digest(segments, value) for segments, _path, value in leaf_paths(args)]
    if not leaves:
        raise ValueError("arguments have no fields to commit to")
    if len(leaves) > MAX_FIELDS:
        raise ValueError(f"arguments have {len(leaves)} fields, more than the {MAX_FIELDS} committed")
    return levels(leaves)[-1][0].hex()


def _inclusion(path_index: int, tree_size: int, leaves: list[bytes]) -> list[str]:
    """Sibling hashes, in the order a verifier consumes them."""
    tree = levels(leaves)
    siblings: list[str] = []
    index = path_index
    for level in tree[:-1]:
        if index % 2 == 1:
            siblings.append(level[index - 1].hex())
        elif index + 1 < len(level):
            siblings.append(level[index + 1].hex())
        index //= 2
    return siblings


def build(args: Any, wanted, args_sha256: str | None = None) -> dict:
    """A bundle revealing `wanted` paths, each provable against one root."""
    ordered = leaf_paths(args)
    digests = [leaf_digest(segments, value) for segments, _path, value in ordered]
    index_of = {path: position for position, (_segments, path, _value) in enumerate(ordered)}
    root = levels(digests)[-1][0].hex()

    fields = []
    proofs = []
    for path in wanted:
        if path not in index_of:
            raise KeyError(f"no argument at path {path!r}")
        position = index_of[path]
        segments, name, value = ordered[position]
        fields.append({"path": name, "segments": list(segments), "value": value})
        proofs.append(
            {
                "path": name,
                "index": position,
                "siblings": _inclusion(position, len(digests), digests),
            }
        )
    bundle = {
        "v": BUNDLE_VERSION,
        "root": root,
        "tree_size": len(digests),
        "fields": fields,
        "proofs": proofs,
    }
    if args_sha256:
        bundle["args_sha256"] = args_sha256
    return bundle


def _root_from_proof(leaf: bytes, index: int, tree_size: int, siblings: list[str]) -> str:
    node = leaf
    position = index
    size = tree_size
    remaining = list(siblings)
    while size > 1:
        if position % 2 == 1:
            if not remaining:
                raise ValueError("proof ends before the tree does")
            node = _node_digest(bytes.fromhex(remaining.pop(0)), node)
        elif position + 1 < size:
            if not remaining:
                raise ValueError("proof ends before the tree does")
            node = _node_digest(node, bytes.fromhex(remaining.pop(0)))
        position //= 2
        size = (size + 1) // 2
    if remaining:
        raise ValueError("proof carries hashes the tree does not use")
    return node.hex()


def verify(bundle: Any, expected_root: str | None = None) -> tuple[bool, list[str]]:
    """Recompute every revealed field's root. Returns (ok, problems)."""
    problems: list[str] = []
    if not isinstance(bundle, dict):
        return False, ["bundle is not an object"]
    if bundle.get("v") != BUNDLE_VERSION:
        return False, [f"bundle version is {bundle.get('v')!r}, expected {BUNDLE_VERSION}"]
    root = bundle.get("root")
    tree_size = bundle.get("tree_size")
    fields = bundle.get("fields")
    proofs = bundle.get("proofs")
    if not isinstance(root, str) or len(root) != 64:
        return False, ["bundle.root is not a sha256 hex digest"]
    if not isinstance(tree_size, int) or tree_size < 1:
        return False, ["bundle.tree_size is not a positive integer"]
    if not isinstance(fields, list) or not isinstance(proofs, list):
        return False, ["bundle.fields and bundle.proofs must be lists"]
    if not fields:
        return False, ["bundle reveals no fields, so it proves nothing"]
    if len(fields) != len(proofs):
        return False, ["bundle has a different number of fields and proofs"]

    proof_by_path = {}
    for proof in proofs:
        if not isinstance(proof, dict):
            problems.append("a proof is not an object")
            continue
        path = proof.get("path")
        if not isinstance(path, str):
            problems.append("a proof names no path")
            continue
        if path in proof_by_path:
            problems.append(f"path {path!r} appears twice, so one of the two is not the field it claims")
            continue
        proof_by_path[path] = proof

    for field in fields:
        if not isinstance(field, dict) or not isinstance(field.get("path"), str):
            problems.append("a revealed field has no path")
            continue
        path = field["path"]
        segments = field.get("segments")
        if not isinstance(segments, list) or not all(
            isinstance(segment, (str, int)) and not isinstance(segment, bool) for segment in segments
        ):
            problems.append(f"field {path!r} does not name its segments")
            continue
        if render(segments) != path:
            problems.append(
                f"field {path!r} is not the name its segments render to ({render(segments)!r}): "
                "the label and the committed leaf disagree"
            )
            continue
        proof = proof_by_path.get(path)
        if proof is None:
            problems.append(f"field {path!r} has no inclusion proof")
            continue
        index = proof.get("index")
        siblings = proof.get("siblings")
        if not isinstance(index, int) or not isinstance(siblings, list):
            problems.append(f"proof for {path!r} is malformed")
            continue
        if index < 0 or index >= tree_size:
            problems.append(f"proof for {path!r} points outside the tree")
            continue
        try:
            rebuilt = _root_from_proof(leaf_digest(segments, field.get("value")), index, tree_size, siblings)
        except ValueError as exc:
            problems.append(f"proof for {path!r}: {exc}")
            continue
        if rebuilt != root:
            problems.append(
                f"field {path!r} does not rebuild the root: it is not from the call this "
                "receipt commits to"
            )

    seen = {field.get("path") for field in fields if isinstance(field, dict)}
    for path in proof_by_path:
        if path not in seen:
            problems.append(f"proof for {path!r} reveals no field")

    if expected_root is not None and root != expected_root:
        problems.append(f"bundle root {root} is not the root this receipt signs ({expected_root})")
    return (not problems), problems
