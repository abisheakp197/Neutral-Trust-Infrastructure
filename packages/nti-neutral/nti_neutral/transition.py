"""Rotate a signing key without breaking the evidence already written.

An audit record that must survive ten years will outlive its key. Rotating means
the verifier of tomorrow holds a new key and meets receipts signed by the old one,
and the honest way to bridge that is a statement signed by *both* keys: the old
key says "this is my successor", the new key says "I accept the fixture". One
signature alone proves only that one holder agrees, which is what an attacker who
has stolen the old key also achieves.

    {"v": 1, "schema": "nti.key-transition/1",
     "old": {"alg": "ed25519", "public_key": "<hex>"},
     "new": {"alg": "ed25519", "public_key": "<hex>"},
     "effective_at": "2027-05-18T00:00:00Z",
     "old_signature": "<hex>", "new_signature": "<hex>"}

What this proves: whoever held the old key endorsed the new one, and whoever
holds the new key accepted the endorsement. What it does not prove: when that
happened. A transition with no external timestamp can be backdated by anyone who
holds both keys, which is why the recommendation is to anchor the statement in
the same log as the receipts, not to keep it in a drawer.

Algorithms: the two keys may differ, which is the point of a migration from a
classical signature to a post-quantum one. Only Ed25519 is verified here; a
statement naming an algorithm this package cannot check is reported as
`undecidable`, never as accepted or refused.
"""

from __future__ import annotations

import json

from . import ed25519
from .adapters.base import ACCEPT, REJECT, UNDECIDABLE, Result, canonical_bytes

SCHEMA = "nti.key-transition/1"
VERSION = 1
VERIFIERS = {"ed25519": ed25519.verify}


def build(old_seed, new_seed, effective_at, algorithm="ed25519"):
    """Produce a cross-signed statement. Seeds are test fixtures, not keys to keep."""
    statement = {
        "v": VERSION,
        "schema": SCHEMA,
        "old": {"alg": algorithm, "public_key": ed25519.public_key(old_seed).hex()},
        "new": {"alg": algorithm, "public_key": ed25519.public_key(new_seed).hex()},
        "effective_at": effective_at,
    }
    body = canonical_bytes(statement)
    statement["old_signature"] = ed25519.sign(old_seed, body).hex()
    statement["new_signature"] = ed25519.sign(new_seed, body).hex()
    return statement


def body(statement) -> bytes:
    return canonical_bytes({key: value for key, value in statement.items()
                            if key not in ("old_signature", "new_signature")})


def verify(statement) -> Result:
    if not isinstance(statement, dict):
        return Result(REJECT, ["statement is not an object"])
    if statement.get("schema") != SCHEMA:
        return Result(REJECT, [f"schema is {statement.get('schema')!r}, expected {SCHEMA}"])
    if statement.get("v") != VERSION:
        return Result(REJECT, [f"version is {statement.get('v')!r}, expected {VERSION}"])
    sides = {}
    for name in ("old", "new"):
        side = statement.get(name)
        if not isinstance(side, dict) or "alg" not in side or "public_key" not in side:
            return Result(REJECT, [f"{name} side is missing its algorithm or its key"])
        algorithm = side["alg"]
        if algorithm not in VERIFIERS:
            return Result(UNDECIDABLE, [f"{name} key uses {algorithm!r}, which this package cannot check"],
                          algorithm, None)
        sides[name] = side
    if sides["old"]["public_key"] == sides["new"]["public_key"]:
        return Result(REJECT, ["the two sides name the same key, so nothing is being migrated"])
    signed = body(statement)
    for name, signature_field in (("old", "old_signature"), ("new", "new_signature")):
        signature = statement.get(signature_field)
        if not isinstance(signature, str):
            return Result(REJECT, [f"no {signature_field}: the {name} holder did not endorse this"])
        try:
            raw = bytes.fromhex(signature)
            public = bytes.fromhex(sides[name]["public_key"])
        except ValueError:
            return Result(REJECT, [f"{signature_field} or the {name} key is not hex"])
        if not VERIFIERS[sides[name]["alg"]](public, signed, raw):
            return Result(REJECT, [f"{name} signature does not verify over the statement"])
    return Result(ACCEPT, [], sides["new"]["alg"], sides["new"]["alg"].startswith("ml-dsa"))


def dumps(statement) -> str:
    return json.dumps(statement, indent=2, sort_keys=True)
