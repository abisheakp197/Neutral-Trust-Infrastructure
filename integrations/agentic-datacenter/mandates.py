"""Whether a principal holds a contract, from signed mandate statements.

A port of the rule in agentic-datacenter's ``docs/reference/mandate-statements.md``
(ADR 0039, 0040, 0048), so that a gate living outside their package reaches the
same conclusion from the same bytes. The rule, in their words and mine:

1. A statement **counts** when its ``id`` is the content address of its body, its
   issuer is known to the site, it is signed with a key of that issuer that was
   valid when it was issued and when the site first saw it, the signature
   verifies, it was not issued in the future, and it is either a delegation or
   comes from an issuer the site trusts to give mandates. One that does not count
   neither gives nor takes away.
2. The statements that count for one principal must form **one chain**: one that
   supersedes nothing, each other superseding the one before it. The last is the
   head. With no chain, or more than one, authority is not established.
3. The principal **holds** a contract when the head lists it, the head has not
   expired, and, if the head is a delegation, whoever passed it on holds it too.

Order comes from ``supersedes``, not from arrival: a chain presented backwards is
the same chain. ``first_seen_ms`` is the site's own record of when it saw each
statement, and it is what stops a statement signed with a retired key being dated
back into validity.

The acceptance test is their published vectors, ``mandate-vectors.json`` and
``mandate-vectors-grant-bound.json``: 75 queries over 46 cases, all of which this
module must answer as they do. ``mandates_vectors.py`` runs them.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = "agentic_datacenter.mandate/2"
BODY = (
    "schema",
    "principal",
    "contracts",
    "issuer",
    "issued_at_ms",
    "expires_at_ms",
    "supersedes",
    "delegation",
    "reason",
)
HOLDINGS, GRANT_BOUND = "holdings", "grant_bound"
MODELS = (HOLDINGS, GRANT_BOUND)
MAX_DEPTH = 8

Statement = Mapping[str, Any]
Issuer = Mapping[str, Any]


def canonical_json(value: Any) -> bytes:
    """UTF-8 JSON with sorted keys and no whitespace: what a statement's id addresses."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _signed_bytes(statement: Statement) -> bytes:
    return canonical_json({name: statement.get(name) for name in BODY})


def statement_id(statement: Statement) -> str:
    return "sha256:" + hashlib.sha256(_signed_bytes(statement)).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Finding:
    """What a set of statements establishes about one principal and one contract."""

    established: bool
    holds: bool
    kind: str = ""
    head: str = ""
    ignored: tuple[tuple[str, str], ...] = ()


def not_counted(
    statement: Statement,
    principal: str,
    issuers: Sequence[Issuer],
    now_ms: int,
    first_seen: Mapping[str, int] | None = None,
) -> str:
    """Why *statement* does not count; empty when it does."""
    if statement.get("schema") != SCHEMA:
        return "unknown schema"
    if statement.get("principal") != principal:
        return "names another principal"
    contracts, issued = statement.get("contracts"), statement.get("issued_at_ms")
    expires = statement.get("expires_at_ms")
    if not isinstance(contracts, list) or not all(isinstance(c, str) for c in contracts):
        return "contracts is not a list of names"
    if not _is_int(issued):
        return "issued_at_ms is not an integer"
    if expires is not None and not _is_int(expires):
        return "expires_at_ms is neither null nor an integer"
    if not isinstance(statement.get("delegation"), bool):
        return "delegation is not true or false"
    if not isinstance(statement.get("issuer"), str) or not isinstance(statement.get("reason"), str):
        return "issuer or reason is not text"
    earlier = statement.get("supersedes")
    if earlier is not None and not isinstance(earlier, str):
        return "supersedes is neither null nor an id"
    try:
        addressed = statement_id(statement)
    except (TypeError, ValueError):
        return "the body cannot be written as canonical JSON"
    if statement.get("id") != addressed:
        return "id is not the content address of the body"

    signature = statement.get("signature")
    if not isinstance(signature, Mapping) or signature.get("alg") != "Ed25519":
        return "no Ed25519 signature"
    known = [i for i in issuers if i.get("name") == statement.get("issuer")]
    if not known:
        return "issuer is not known"
    record = next((i for i in known if i.get("key_id") == signature.get("key_id")), None)
    if record is None:
        return "signed with a key that is not the issuer's"
    try:
        public = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(str(record["public_key"]), validate=True)
        )
        public.verify(
            base64.b64decode(str(signature.get("value")), validate=True), _signed_bytes(statement)
        )
    except (InvalidSignature, ValueError, KeyError):
        return "signature does not verify"

    start, end = record.get("valid_from_ms", 0), record.get("valid_until_ms")
    if not _is_int(start) or issued < start:
        return "issued before the key was valid"
    if end is not None and (not _is_int(end) or issued >= end):
        return "issued after the key was retired"
    if first_seen is not None:
        seen = first_seen.get(str(statement["id"]))
        if seen is None:
            return "the site has not seen it"
        if seen < issued:
            return "seen before it says it was issued"
        if end is not None and seen >= end:
            return "first seen after the key was retired"
        if seen > now_ms:
            return "first seen in the future"
    if not statement["delegation"] and record.get("root") is not True:
        return "issuer may only pass on what it holds"
    if issued > now_ms:
        return "issued in the future"
    return ""


def _chain(counted: Mapping[str, Statement]) -> list[Statement] | None:
    """The statements that count, oldest first; None when they are not one chain."""
    roots = [s for s in counted.values() if s.get("supersedes") is None]
    if len(roots) != 1:
        return None
    after: dict[str, Statement] = {}
    for statement in counted.values():
        earlier = statement.get("supersedes")
        if earlier is None:
            continue
        if earlier not in counted or str(earlier) in after:
            return None
        after[str(earlier)] = statement
    chain = [roots[0]]
    while str(chain[-1]["id"]) in after:
        chain.append(after[str(chain[-1]["id"])])
    return chain if len(chain) == len(counted) else None


def _counted_chain(
    statements: Sequence[Statement],
    issuers: Sequence[Issuer],
    principal: str,
    now_ms: int,
    first_seen: Mapping[str, int] | None,
) -> tuple[list[Statement] | None, list[tuple[str, str]]]:
    counted: dict[str, Statement] = {}
    ignored: list[tuple[str, str]] = []
    for statement in statements:
        if statement.get("principal") != principal:
            continue
        why = not_counted(statement, principal, issuers, now_ms, first_seen)
        if why:
            ignored.append((str(statement.get("id", "")), why))
        else:
            counted[str(statement["id"])] = statement
    return _chain(counted), ignored


def _bound(
    head: Statement,
    statements: Sequence[Statement],
    issuers: Sequence[Issuer],
    now_ms: int,
    first_seen: Mapping[str, int] | None,
) -> bool | None:
    """Whether a delegation is under the grant its issuer holds now; None if nothing is."""
    chain, _ = _counted_chain(statements, issuers, str(head["issuer"]), now_ms, first_seen)
    if chain is None:
        return None
    issued = head["issued_at_ms"]
    earlier = [s for s in chain if _is_int(s["issued_at_ms"]) and s["issued_at_ms"] <= issued]
    if not earlier or earlier[-1] is not chain[-1]:
        return False
    listed, granted = head["contracts"], chain[-1]["contracts"]
    return set(listed) <= set(granted)


def _ever(
    statements: Sequence[Statement],
    issuers: Sequence[Issuer],
    principal: str,
    contract_id: str,
    now_ms: int,
    depth: int,
    first_seen: Mapping[str, int] | None = None,
) -> bool:
    """Whether a statement that counts ever gave *principal* the contract."""
    if depth == 0:
        return False
    for statement in statements:
        listed = statement.get("contracts")
        if statement.get("principal") != principal or not isinstance(listed, list):
            continue
        if contract_id not in listed:
            continue
        if not_counted(statement, principal, issuers, now_ms, first_seen):
            continue
        if not statement["delegation"]:
            return True
        if _ever(statements, issuers, str(statement["issuer"]), contract_id, now_ms, depth - 1,
                 first_seen):
            return True
    return False


def current(
    statements: Sequence[Statement],
    issuers: Sequence[Issuer],
    principal: str,
    contract_id: str,
    now_ms: int,
    first_seen: Mapping[str, int] | None = None,
    model: str = HOLDINGS,
) -> Finding:
    """Whether *principal* holds *contract_id* at *now_ms*."""
    if model not in MODELS:
        raise ValueError(f"an authorization model is one of {', '.join(MODELS)}, not {model!r}")
    return _current(statements, issuers, principal, contract_id, now_ms, MAX_DEPTH,
                    first_seen, model)


def _current(
    statements: Sequence[Statement],
    issuers: Sequence[Issuer],
    principal: str,
    contract_id: str,
    now_ms: int,
    depth: int,
    first_seen: Mapping[str, int] | None = None,
    model: str = HOLDINGS,
) -> Finding:
    chain, ignored = _counted_chain(statements, issuers, principal, now_ms, first_seen)
    if chain is None or depth == 0:
        return Finding(False, False, ignored=tuple(ignored))
    head = chain[-1]
    listed, expires = head["contracts"], head.get("expires_at_ms")
    live = expires is None or (_is_int(expires) and now_ms < expires)
    holds = contract_id in listed and live
    unbound = False
    if holds and head["delegation"] and model == GRANT_BOUND:
        bound = _bound(head, statements, issuers, now_ms, first_seen)
        if bound is None:
            return Finding(False, False, ignored=tuple(ignored))
        holds, unbound = bound, not bound
    if holds and head["delegation"]:
        giver = _current(
            statements, issuers, str(head["issuer"]), contract_id, now_ms, depth - 1,
            first_seen, model,
        )
        if not giver.established:
            return Finding(False, False, ignored=tuple(ignored))
        holds = giver.holds
        unbound = giver.kind == "unbound"
    if holds:
        return Finding(True, True, head=str(head["id"]), ignored=tuple(ignored))
    before = _ever(statements, issuers, principal, contract_id, now_ms, depth, first_seen)
    kind = "unbound" if unbound else "ended" if before else "never_held"
    return Finding(True, False, kind, str(head["id"]), tuple(ignored))
