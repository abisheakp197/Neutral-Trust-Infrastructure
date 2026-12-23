"""Binding an executed effect to an authority that existed before it ran.

This is the answer to the authorization gap. A receipt says what a key signed.
It does not say that anyone was allowed to do it, and the two are easy to
confuse because both arrive as signed JSON.

The authority has to come from somewhere else. Two primitives already in this
repository, both ported from agentic-datacenter's published ADRs and tested
against their vectors, provide it:

    authorizations.find(...)  one signed authorisation of one exact action, with
                              the arguments inside the signature, an expiry and
                              single use (ADR 0049)
    mandates.current(...)     whether a principal holds a contract at all
                              (ADR 0039/0040/0048)

Neither is wired into receipt verification today. This module wires them in
without touching the receipt format: the authority is presented beside the
receipt, and the verifier checks that the effect the receipt commits to is the
effect the authority names. If no authority is presented the answer is
INCONCLUSIVE, never PASS, because a valid signature is not an authorisation.

What this cannot do, and says so: nothing here proves the authority document
itself was signed by someone the *receiver* trusts. `signers` is a receiver-side
list, and the same trust store that names issuers must name authorisers for the
chain to mean anything. That is a deployment obligation, not a property of the
bytes.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO = Path(__file__).resolve().parents[3]
_ADC = _REPO / "integrations" / "agentic-datacenter"
if str(_ADC) not in sys.path:
    sys.path.insert(0, str(_ADC))

import authorizations  # noqa: E402
import mandates  # noqa: E402

PRESENT_AND_BOUND = "authorization_bound"
NO_AUTHORIZATION = "no_authorization_presented"
OTHER_ACTION = "authorization_is_for_another_action"
NO_STANDING = "authorization_signer_has_no_standing"
NOT_YET = "authorization_not_yet_valid"
EXPIRED = "authorization_expired"
USED = "authorization_already_used"
NOT_SIGNED = "authorization_not_signed"
EFFECT_MISMATCH = "authorization_names_another_effect"
CAPABILITY_MISMATCH = "receipt_capability_is_not_the_authorized_contract"
NOT_POST_QUANTUM = "authorization_is_not_post_quantum"

# The ported rule speaks the ADR's vocabulary ("other_action", "not_yet", ...).
# The constants above are what a caller reports. Without this map the verdict
# mapping below never matches, and a not-yet-valid authorisation is reported as a
# contradiction instead of as an unknown.
REASONS = {
    "not_signed": NOT_SIGNED,
    "not_post_quantum": NOT_POST_QUANTUM,
    "no_standing": NO_STANDING,
    "other_action": OTHER_ACTION,
    "not_yet": NOT_YET,
    "expired": EXPIRED,
    "used": USED,
    "none_presented": NO_AUTHORIZATION,
}


@dataclass(frozen=True)
class Binding:
    """The result of comparing an authority with a receipt.

    `holds` is the only field a caller may branch on for authorisation, and it is
    false whenever anything is missing. `why` is one of the constants above.
    """

    holds: bool
    why: str
    authorization_id: str | None = None
    detail: str = ""
    effect_digest: str | None = None

    @property
    def verdict(self) -> str:
        """Only an absent authority is an unknown.

        Everything else here is a fact the receiver holds: the document is for
        another action, unsigned, outside its window, not post-quantum when the
        policy requires it, or already consumed. Those are refusals, and calling
        them unknown would let a receiver that has the evidence report that it
        does not.
        """
        if self.holds:
            return "PASS"
        if self.why == NO_AUTHORIZATION:
            return "INCONCLUSIVE"
        return "FAIL"


def bind(
    *,
    receipt: dict,
    authorizations_presented: Sequence[Mapping[str, Any]] | None,
    signers: Sequence[Mapping[str, Any]],
    principal: str,
    contract_id: str,
    arguments: Mapping[str, Any],
    now_ms: int,
    used: Sequence[str] = (),
    require_post_quantum: bool = False,
) -> Binding:
    """Decide whether *receipt* executed the action *authorizations_presented* allows."""
    action = receipt.get("action")
    if not isinstance(action, dict):
        return Binding(False, NO_AUTHORIZATION, detail="the receipt carries no action block")
    if not authorizations_presented:
        return Binding(
            False,
            NO_AUTHORIZATION,
            detail=(
                "no signed authorisation was presented. A valid receipt signature shows that a key "
                "signed these bytes; it does not show that anyone permitted the operation"
            ),
        )
    if not signers:
        return Binding(
            False,
            NO_STANDING,
            detail="the receiver named no authorisation signers, so no authorisation can be accepted",
        )
    authority = check(
        authorizations_presented=authorizations_presented,
        signers=signers,
        principal=principal,
        contract_id=contract_id,
        arguments=arguments,
        now_ms=now_ms,
        used=used,
        require_post_quantum=require_post_quantum,
    )
    if not authority.holds:
        return authority
    if action.get("capability_id") != contract_id:
        return Binding(
            False,
            CAPABILITY_MISMATCH,
            detail=(
                f"the receipt names capability {action.get('capability_id')!r}, the authorisation "
                f"names contract {contract_id!r}"
            ),
        )

    found = authority.authorization_id
    # The authorisation names the arguments; the receipt commits to a digest of
    # them. Comparing the two is what stops a signed receipt for a different
    # effect being presented under an authority that would not have allowed it.
    expected = digest_of(arguments)
    actual = action.get("payload_hash")
    if actual != expected:
        return Binding(
            False,
            EFFECT_MISMATCH,
            found,
            f"the authorised effect is {expected}, the receipt commits to {actual}",
            expected,
        )
    return Binding(True, PRESENT_AND_BOUND, found, "", expected)


def check(
    *,
    authorizations_presented: Sequence[Mapping[str, Any]] | None,
    signers: Sequence[Mapping[str, Any]],
    principal: str,
    contract_id: str,
    arguments: Mapping[str, Any],
    now_ms: int,
    used: Sequence[str] = (),
    require_post_quantum: bool = False,
) -> Binding:
    """Whether an authority holds for this principal, contract and argument set.

    This is the half of the binding that has nothing to do with a receipt, and
    it is what an executing agent should call before acting. `bind` calls it and
    then compares the result with what a receipt committed to.
    """
    if not authorizations_presented:
        return Binding(
            False,
            NO_AUTHORIZATION,
            detail=(
                "no signed authorisation was presented. A valid receipt signature shows that a key "
                "signed these bytes; it does not show that anyone permitted the operation"
            ),
        )
    if not signers:
        return Binding(
            False,
            NO_STANDING,
            detail="the receiver named no authorisation signers, so no authorisation can be accepted",
        )
    found, why = authorizations.find(
        authorizations_presented, signers, principal, contract_id, arguments, now_ms, used,
        ("ML-DSA-87",) if require_post_quantum else None,
    )
    if not found:
        code = REASONS.get(why, why)
        detail = (
            "the authorisation is signed with a classical algorithm and this receiver requires "
            "post-quantum authority"
            if code == NOT_POST_QUANTUM
            else f"no presented authorisation holds for this step ({why})"
        )
        return Binding(False, code, detail=detail)
    return Binding(True, PRESENT_AND_BOUND, found, "", digest_of(arguments))


def digest_of(arguments: Mapping[str, Any]) -> str:
    import hashlib

    return hashlib.sha256(authorizations.canonical(dict(arguments))).hexdigest()


def signer_entry(
    name: str, public_key: bytes | None = None, algorithm: str = "Ed25519", *,
    public_key_hex: str | None = None,
) -> dict:
    """The shape the action-authorisation ADR expects for a receiver-side signer.

    The ADR names Ed25519 and writes the key as base64. An ML-DSA-87 entry is an
    extension of this repository, not of the ADR: it carries `public_key_hex`
    and signs hex, matching the receipt format. A receiver that lists an ML-DSA
    signer accepts those authorisations; one that does not, or a policy that
    requires post-quantum authority, decides which of the two it will take.
    """
    import base64
    import hashlib

    if algorithm == "Ed25519":
        if public_key is None:
            raise ValueError("an Ed25519 signer entry needs the raw 32-byte public key")
        return {
            "name": name,
            "alg": "Ed25519",
            "key_id": "sha256:" + hashlib.sha256(public_key).hexdigest(),
            "public_key": base64.b64encode(public_key).decode("ascii"),
        }
    if algorithm == "ML-DSA-87":
        if public_key_hex is None:
            raise ValueError("an ML-DSA-87 signer entry needs public_key_hex")
        return {
            "name": name,
            "alg": "ML-DSA-87",
            "key_id": "sha256:" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest(),
            "public_key_hex": public_key_hex,
        }
    raise ValueError(f"{algorithm} is not supported by the action-authorisation ADR")


def sign_authorization(
    *,
    principal: str,
    contract_id: str,
    arguments: Mapping[str, Any],
    signer_name: str,
    signer_key,
    signer_public: bytes | None = None,
    issued_at_ms: int,
    expires_at_ms: int,
    reason: str = "",
    algorithm: str = "Ed25519",
) -> dict:
    """Produce an authorisation in the ADR's shape, signed with Ed25519 or ML-DSA-87.

    `signer_key` is an `Ed25519PrivateKey`, or an object with `sign` and
    `public_key_hex` for ML-DSA-87. This helper exists so the examples do not each
    re-derive the content address and the signed bytes; the verification path is
    the ported rule, not this function.
    """
    import base64
    import hashlib

    body = {
        "schema": authorizations.SCHEMA,
        "principal": principal,
        "contract_id": contract_id,
        "arguments": dict(arguments),
        "signer": signer_name,
        "issued_at_ms": int(issued_at_ms),
        "expires_at_ms": int(expires_at_ms),
        "reason": reason,
    }
    if algorithm == "Ed25519":
        return authorizations.sign(body, key=signer_key, algorithm="Ed25519")
    if algorithm == "ML-DSA-87":
        return authorizations.sign(body, key=signer_key, algorithm="ML-DSA-87")
    raise ValueError(f"{algorithm} is not a signature algorithm this document defines")


def holdings(
    *,
    statements: Sequence[Mapping[str, Any]],
    issuers: Sequence[Mapping[str, Any]],
    principal: str,
    contract_id: str,
    now_ms: int,
    first_seen: Mapping[str, int] | None = None,
) -> tuple[bool, str]:
    """Whether *principal* holds *contract_id*, from signed mandate statements.

    Returns (holds, why). `why` is empty when it holds, and otherwise names the
    reason the chain did not establish the contract, so a caller can report
    "no standing" without guessing.
    """
    finding = mandates.current(
        statements=statements,
        issuers=issuers,
        principal=principal,
        contract_id=contract_id,
        now_ms=now_ms,
        first_seen=first_seen or {},
    )
    if finding.holds:
        return True, ""
    if not finding.established:
        return False, f"the mandate chain does not establish a holding ({finding.kind or 'no head'})"
    return False, f"the head {finding.head or '(unnamed)'} does not list {contract_id!r}"
