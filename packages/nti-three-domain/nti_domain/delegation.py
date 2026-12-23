"""What a delegation says, and whether an execution falls inside it.

A delegation is the part of the story a receipt cannot carry. The receipt says
what agent B signed; the delegation says what agent A asked for, what A was
willing to allow, and by when. The verifier's job is to check that the second
actually covers the first, and to say which part failed when it does not.

Schema, `nti.delegation/1`:

    {"schema": "nti.delegation/1",
     "delegation_id": "dlg-...",
     "parent_delegation_id": null,
     "delegator": "agent:planner@org:alpha",
     "delegate": "agent:executor@org:alpha",
     "scope": {"contract_id": "contract:supply",
               "operations": ["fulfil"],
               "max_units": 2400},
     "expected_effect": {...},
     "expected_effect_digest": "<sha256 of canonical expected_effect>",
     "authorization_id": "sha256:...",
     "issued_at_ms": 1766400000000,
     "expires_at_ms": 1766403600000}

The expected effect digest is what ties the delegation to the receipt. Without
it a delegation names a kind of action, and a receipt for any action of that kind
would fit. With it, the receipt either commits to the effect that was asked for
or it does not.

Constraints are checked, not assumed: an operation outside `operations`, a unit
count above `max_units`, an effect that is not the expected one, or a moment
outside the window all refuse. A delegation that cannot be read refuses too,
because a document nobody can parse is not a permission.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from .receipts import digest_of_effect

SCHEMA_V1 = "nti.delegation/1"
SCHEMA = "nti.delegation/2"
SCHEMAS = (SCHEMA_V1, SCHEMA)
REQUIRED = (
    "delegation_id",
    "delegator",
    "delegate",
    "scope",
    "expected_effect",
    "expected_effect_digest",
    "issued_at_ms",
    "expires_at_ms",
)

NOT_THE_DELEGATE = "not_the_delegate"
NOT_YET_VALID = "delegation_not_yet_valid"
EXPIRED = "delegation_expired"
EFFECT_DIGEST_MISMATCH = "delegation_expected_effect_does_not_match_its_own_effect"
OPERATION_NOT_IN_SCOPE = "operation_not_in_scope"
SCOPE_EXCEEDED = "scope_exceeded"
PARENT_MISMATCH = "parent_delegation_mismatch"
CHILD_WIDER_THAN_PARENT = "child_delegation_wider_than_parent"
ALREADY_USED = "delegation_already_used"
MALFORMED = "delegation_is_malformed"
UNSIGNED = "delegation_is_unsigned"
BAD_SIGNATURE = "delegation_signature_does_not_verify"
UNKNOWN_SIGNER = "delegation_signer_not_known"
UNKNOWN_DELEGATION = "no_delegation_presented"
BOUND = "delegation_bound"


class DelegationError(ValueError):
    pass


@dataclass(frozen=True)
class Delegation:
    delegation_id: str
    delegator: str
    delegate: str
    scope: dict
    expected_effect: Any
    expected_effect_digest: str
    issued_at_ms: int
    expires_at_ms: int
    parent_delegation_id: str | None = None
    authorization_id: str | None = None
    signed: bool = False
    signature_key_id: str | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def contract_id(self) -> str | None:
        return self.scope.get("contract_id")

    @property
    def operations(self) -> tuple[str, ...]:
        value = self.scope.get("operations")
        return tuple(value) if isinstance(value, list) else ()

    @property
    def max_units(self) -> int | None:
        value = self.scope.get("max_units")
        return value if isinstance(value, int) and not isinstance(value, bool) else None


def body_of(document: Mapping[str, Any]) -> dict:
    """The document as signed: everything except the signature itself."""
    return {name: value for name, value in document.items() if name != "signature"}


def sign(document: Mapping[str, Any], *, key) -> dict:
    """Return a signed copy, as `nti.delegation/2`.

    Signing the body rather than the whole document is what makes the signature
    checkable by anyone: the signature cannot be inside the bytes it signs.
    """
    from .receipts import canonical_bytes, key_id_of

    body = body_of(document)
    body["schema"] = SCHEMA
    signature = key.sign_bytes(canonical_bytes(body))
    return {
        **body,
        "signature": {"alg": "ML-DSA-87", "value": signature.hex(), "key_id": key_id_of(key)},
    }


def verify_signature(document: Mapping[str, Any], *, public_key_hex: str) -> tuple[bool, str]:
    """Check the signature over the body. Returns (ok, detail)."""
    from . import verify as verify_module
    from .receipts import canonical_bytes

    signature = document.get("signature")
    if not isinstance(signature, Mapping) or not isinstance(signature.get("value"), str):
        return False, f"{UNSIGNED}: the delegation carries no signature"
    try:
        report = verify_module.verify_signature(
            public_key_hex=public_key_hex,
            message=canonical_bytes(body_of(document)),
            signature_hex=signature["value"],
        )
    except verify_module.MalformedEvidence as exc:
        return False, f"{BAD_SIGNATURE}: {exc}"
    if report.get("evidence_verdict") != "PASS":
        return False, (
            f"{BAD_SIGNATURE}: the signature over the delegation body does not verify under "
            f"the key the delegator is known by"
        )
    return True, ""


def resolve_signer(document: Mapping[str, Any], signers: Mapping[str, str] | None) -> tuple[str | None, str]:
    """Which key should have signed this, according to the receiver's list."""
    signature = document.get("signature")
    key_id = signature.get("key_id") if isinstance(signature, Mapping) else None
    if not signers:
        return None, "the receiver named no delegation signers"
    if key_id and key_id in signers:
        return signers[key_id], ""
    return None, (
        f"{UNKNOWN_SIGNER}: the delegation was signed by {key_id!r}, which is not in the "
        f"receiver's list of {len(signers)} delegation signers"
    )


def parse(document: Any) -> Delegation:
    if not isinstance(document, Mapping):
        raise DelegationError(MALFORMED + ": a delegation is an object")
    missing = [name for name in REQUIRED if name not in document]
    if missing:
        raise DelegationError(f"{MALFORMED}: missing {', '.join(missing)}")
    if document.get("schema") not in SCHEMAS:
        raise DelegationError(
            f"{MALFORMED}: schema is {document.get('schema')!r}, expected one of {list(SCHEMAS)}"
        )
    for name in ("issued_at_ms", "expires_at_ms"):
        if type(document[name]) is not int:
            raise DelegationError(f"{MALFORMED}: {name} is not an integer")
    if document["expires_at_ms"] <= document["issued_at_ms"]:
        raise DelegationError(f"{MALFORMED}: expires_at_ms is not after issued_at_ms")
    if not isinstance(document["scope"], Mapping):
        raise DelegationError(f"{MALFORMED}: scope is not an object")
    # The digest has to describe the effect that travels with it, or the
    # document is internally inconsistent and nothing downstream can be trusted.
    computed = digest_of_effect(document["expected_effect"])
    if computed != document["expected_effect_digest"]:
        raise DelegationError(
            f"{EFFECT_DIGEST_MISMATCH}: expected_effect_digest is "
            f"{document['expected_effect_digest']}, recomputed {computed}"
        )
    return Delegation(
        delegation_id=document["delegation_id"],
        delegator=document["delegator"],
        delegate=document["delegate"],
        scope=dict(document["scope"]),
        expected_effect=document["expected_effect"],
        expected_effect_digest=document["expected_effect_digest"],
        issued_at_ms=document["issued_at_ms"],
        expires_at_ms=document["expires_at_ms"],
        parent_delegation_id=document.get("parent_delegation_id"),
        authorization_id=document.get("authorization_id"),
        signed=isinstance(document.get("signature"), Mapping),
        signature_key_id=(document.get("signature") or {}).get("key_id")
        if isinstance(document.get("signature"), Mapping) else None,
        raw=dict(document),
    )


@dataclass(frozen=True)
class Decision:
    ok: bool
    why: str
    detail: str = ""
    operation: str | None = None
    units: int | None = None


def parse_checked(
    document: Any,
    *,
    signers: Mapping[str, str] | None = None,
    require_signature: bool = True,
) -> Delegation:
    """Parse, and require that the delegator signed it.

    A delegation is a permission. An unsigned one is a permission that anybody
    who can write to the transport can grant themselves, so a receiver that
    accepts unsigned delegations has no delegation control at all.
    """
    if not isinstance(document, Mapping):
        raise DelegationError(MALFORMED + ": a delegation is an object")
    if require_signature and not isinstance(document.get("signature"), Mapping):
        raise DelegationError(f"{UNSIGNED}: the receiver requires a signed delegation")
    if isinstance(document.get("signature"), Mapping):
        public_key_hex, why = resolve_signer(document, signers)
        if public_key_hex is None:
            raise DelegationError(why)
        ok, detail = verify_signature(document, public_key_hex=public_key_hex)
        if not ok:
            raise DelegationError(detail)
    return parse(document)


def evaluate(
    delegation: Delegation,
    *,
    delegate: str,
    operation: str,
    now_ms: int,
    effect: Any,
    parent: Delegation | None = None,
    used: tuple[str, ...] = (),
) -> Decision:
    """Whether *delegate* may perform *operation* on *effect* right now."""
    if delegate != delegation.delegate:
        return Decision(
            False, NOT_THE_DELEGATE,
            f"the delegation names {delegation.delegate!r}, the executing agent is {delegate!r}",
            operation,
        )
    if delegation.operations and operation not in delegation.operations:
        return Decision(
            False, OPERATION_NOT_IN_SCOPE,
            f"{operation!r} is not one of {list(delegation.operations)}", operation,
        )
    if now_ms < delegation.issued_at_ms:
        return Decision(False, NOT_YET_VALID,
                        f"the delegation starts at {delegation.issued_at_ms}, now is {now_ms}", operation)
    if now_ms >= delegation.expires_at_ms:
        return Decision(False, EXPIRED,
                        f"the delegation expired at {delegation.expires_at_ms}, now is {now_ms}", operation)
    if delegation.delegation_id in used:
        return Decision(False, ALREADY_USED,
                        f"delegation {delegation.delegation_id} has already been executed", operation)
    if delegation.parent_delegation_id and parent is None:
        return Decision(
            False, PARENT_MISMATCH,
            f"the delegation continues {delegation.parent_delegation_id!r}, which was not presented",
            operation,
        )
    if parent is not None:
        if delegation.parent_delegation_id != parent.delegation_id:
            return Decision(
                False, PARENT_MISMATCH,
                f"the delegation names parent {delegation.parent_delegation_id!r}, "
                f"the one presented is {parent.delegation_id!r}",
                operation,
            )
        if parent.delegate != delegation.delegator:
            return Decision(
                False, PARENT_MISMATCH,
                f"the parent delegates to {parent.delegate!r}, the child was issued by "
                f"{delegation.delegator!r}",
                operation,
            )
        if delegation.expires_at_ms > parent.expires_at_ms:
            return Decision(
                False, CHILD_WIDER_THAN_PARENT,
                f"the child expires at {delegation.expires_at_ms}, after the parent at "
                f"{parent.expires_at_ms}",
                operation,
            )
        if parent.max_units is not None and (delegation.max_units or 0) > parent.max_units:
            return Decision(
                False, CHILD_WIDER_THAN_PARENT,
                f"the child allows {delegation.max_units} units, the parent allows {parent.max_units}",
                operation,
            )

    if digest_of_effect(effect) != delegation.expected_effect_digest:
        return Decision(
            False, "effect_does_not_match_delegation",
            f"the delegation expects {delegation.expected_effect_digest}, the effect presented hashes "
            f"to {digest_of_effect(effect)}",
            operation,
        )

    units = effect.get("units") if isinstance(effect, Mapping) else None
    if isinstance(units, int) and delegation.max_units is not None and units > delegation.max_units:
        return Decision(
            False, SCOPE_EXCEEDED,
            f"{units} units is more than the {delegation.max_units} the delegation allows",
            operation, units,
        )
    return Decision(True, BOUND, "", operation, units if isinstance(units, int) else None)


def bind_receipt(delegation: Delegation, receipt: dict) -> Decision:
    """Whether a receipt is the execution of this delegation and nothing else.

    Three identifiers have to line up, and each fails for its own reason: the
    token reference carries the delegation, the capability names the contract,
    and the effect digest is the one that was asked for. A receipt missing any
    of them is not evidence about this delegation.
    """
    action = receipt.get("action")
    if not isinstance(action, dict):
        return Decision(False, MALFORMED, "the receipt carries no action block")
    if action.get("capability_token_ref") != delegation.delegation_id:
        return Decision(
            False, UNKNOWN_DELEGATION,
            f"the receipt references {action.get('capability_token_ref')!r}, the delegation is "
            f"{delegation.delegation_id!r}",
        )
    if delegation.contract_id and action.get("capability_id") != delegation.contract_id:
        return Decision(
            False, OPERATION_NOT_IN_SCOPE,
            f"the receipt names capability {action.get('capability_id')!r}, the delegation names "
            f"{delegation.contract_id!r}",
        )
    if action.get("payload_hash") != delegation.expected_effect_digest:
        return Decision(
            False, "effect_does_not_match_delegation",
            f"the receipt commits to {action.get('payload_hash')}, the delegation expects "
            f"{delegation.expected_effect_digest}",
        )
    actor = action.get("actor") or ""
    if delegation.delegate and not actor.endswith("@" + delegation.delegate.rsplit("@", 1)[-1]):
        return Decision(
            False, NOT_THE_DELEGATE,
            f"the receipt was executed by {actor!r}, the delegation names {delegation.delegate!r}",
        )
    return Decision(True, BOUND)


def chain(chain_documents: list[Any]) -> list[Delegation]:
    """Parse a delegation chain and check each link is narrower than its parent."""
    parsed = [parse(document) for document in chain_documents]
    by_id = {item.delegation_id: item for item in parsed}
    for item in parsed:
        if item.parent_delegation_id:
            parent = by_id.get(item.parent_delegation_id)
            if parent is None:
                raise DelegationError(
                    f"{PARENT_MISMATCH}: {item.delegation_id} continues "
                    f"{item.parent_delegation_id}, which is not in the chain"
                )
            if parent.delegate != item.delegator:
                raise DelegationError(
                    f"{PARENT_MISMATCH}: {item.delegation_id} was issued by {item.delegator!r}, "
                    f"but {parent.delegation_id} delegates to {parent.delegate!r}"
                )
            if item.expires_at_ms > parent.expires_at_ms:
                raise DelegationError(
                    f"{CHILD_WIDER_THAN_PARENT}: {item.delegation_id} outlives its parent"
                )
            if parent.max_units is not None and (item.max_units or 0) > parent.max_units:
                raise DelegationError(
                    f"{CHILD_WIDER_THAN_PARENT}: {item.delegation_id} allows more units than its parent"
                )
    return parsed
