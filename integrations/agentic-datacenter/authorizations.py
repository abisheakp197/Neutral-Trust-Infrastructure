"""One signed authorization of one exact action, and whether it lets that action run.

A port of the rule in agentic-datacenter's ``docs/reference/action-authorizations.md``
(ADR 0049). A mandate says what a principal may do for a while; an authorization
says a person signed for *this* step, with *these* arguments, until a moment,
once. It holds when:

1. its ``id`` is the content address of its body, it names a signer the site
   lists, it is signed with that signer's key, and the signature verifies;
2. it is for this principal, this contract and these arguments, the same in
   canonical JSON, no more and no fewer;
3. it was issued no later than now, and now is before it expires;
4. it has not been used: the site has not carried out an action under it.

The second rule is the one that matters for a gate that is handed arguments by
a caller: an authorization signed for 21 °C does not let 24 °C through, and the
comparison is over canonical bytes, so it cannot be argued about.

The acceptance test is their published ``action-authorization-vectors.json``:
14 queries over 5 authorizations. ``authorizations_vectors.py`` runs them.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = "agentic_datacenter.action_authorization/1"
BODY = (
    "schema",
    "principal",
    "contract_id",
    "arguments",
    "signer",
    "issued_at_ms",
    "expires_at_ms",
    "reason",
)
WHY = ("not_signed", "not_post_quantum", "no_standing", "other_action", "not_yet", "expired", "used")

# Two encodings, both already in this repository: this document predates the
# receipt format and writes Ed25519 as base64, while receipts write ML-DSA-87 as
# hex. Each algorithm keeps the spelling its own vectors use.
SIGNATURE_ENCODING = {"Ed25519": "base64", "ML-DSA-87": "hex"}
NONE_PRESENTED = "none_presented"

Authorization = Mapping[str, Any]
Signer = Mapping[str, Any]


def _numbers_as_in_rfc_8785(value: Any) -> Any:
    """Numbers as RFC 8785 writes them: 21.0 as 21, and an exponent refused."""
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("a number in an authorization is finite")
        if value != 0 and not 1e-6 <= abs(value) < 1e21:
            raise ValueError(f"{value!r} would be written with an exponent; give it another way")
        return int(value) if value.is_integer() else value
    if isinstance(value, (list, tuple)):
        return [_numbers_as_in_rfc_8785(item) for item in value]
    if isinstance(value, Mapping):
        return {str(k): _numbers_as_in_rfc_8785(v) for k, v in value.items()}
    raise ValueError(f"{type(value).__name__} is not JSON")


def canonical(value: Any) -> bytes:
    """Canonical JSON of this rule: keys sorted, no whitespace, UTF-8."""
    return json.dumps(
        _numbers_as_in_rfc_8785(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _signed_bytes(authorization: Authorization) -> bytes:
    return canonical({name: authorization.get(name) for name in BODY})


def authorization_id(authorization: Authorization) -> str:
    return "sha256:" + hashlib.sha256(_signed_bytes(authorization)).hexdigest()


def _verifies(authorization: Authorization, signers: Sequence[Signer]) -> bool | None:
    """True when signed as it reads, False when not, None when the signer is not listed."""
    signature = authorization.get("signature")
    algorithm = signature.get("alg") if isinstance(signature, Mapping) else None
    if algorithm not in SIGNATURE_ENCODING:
        return False
    try:
        if authorization.get("id") != authorization_id(authorization):
            return False
    except (TypeError, ValueError):
        return False
    signer = next((s for s in signers if s.get("name") == authorization.get("signer")), None)
    if signer is None:
        return None
    if signature.get("key_id") != signer.get("key_id"):
        return False
    try:
        if algorithm == "Ed25519":
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(str(signer["public_key"])))
            key.verify(
                base64.b64decode(str(signature.get("value"))), _signed_bytes(authorization)
            )
        else:
            key = _pqc_verifier(str(signer["public_key_hex"]))
            if not key.verify(_signed_bytes(authorization), str(signature.get("value"))):
                raise ValueError("the ML-DSA-87 signature does not verify")
    except (InvalidSignature, ValueError, KeyError):
        return False
    return True


def _pqc_verifier(public_key_hex: str):
    """A verifier for a bare ML-DSA-87 public key, imported only when needed."""
    try:
        from ube_foundation import PqcVerifier
    except ImportError as error:  # pragma: no cover - the package ships with this repo
        raise ValueError(f"ML-DSA-87 is not available in this build: {error}") from error
    return PqcVerifier.from_public_key_hex(public_key_hex)


def sign(
    body: Mapping[str, Any],
    *,
    key: Any,
    algorithm: str = "Ed25519",
) -> dict[str, Any]:
    """Return *body* with an id and a signature, so a test can present it.

    Signing lives here rather than in the callers so that the encoding and the
    id rule have one implementation. `algorithm` selects which; a receiver's
    policy decides which it will accept.
    """
    if algorithm == "Ed25519":
        private = key if hasattr(key, "sign") else Ed25519PrivateKey.from_private_bytes(bytes(key))
        signed = private.sign(canonical(body))
        value = base64.b64encode(signed).decode("ascii")
        key_id = "sha256:" + hashlib.sha256(private.public_key().public_bytes_raw()).hexdigest()
    elif algorithm == "ML-DSA-87":
        signed = key.sign(canonical(body))
        value = signed if isinstance(signed, str) else bytes(signed).hex()
        key_id = "sha256:" + hashlib.sha256(bytes.fromhex(key.public_key_hex())).hexdigest()
    else:
        raise ValueError(f"{algorithm} is not a signature algorithm this document defines")
    return {
        **dict(body),
        "id": "sha256:" + hashlib.sha256(canonical(body)).hexdigest(),
        "signature": {"alg": algorithm, "key_id": key_id, "value": value},
    }


def why_not(
    authorization: Authorization,
    signers: Sequence[Signer],
    principal: str,
    contract_id: str,
    arguments: Mapping[str, Any],
    now_ms: int,
    used: Sequence[str] = (),
    allowed_algorithms: Sequence[str] | None = None,
) -> str:
    """Why *authorization* does not let this step run; empty when it does.

    `allowed_algorithms` is the receiver's policy. None accepts either algorithm
    this document defines; a receiver that needs post-quantum authority passes
    ("ML-DSA-87",) and an Ed25519 authorisation is then refused as
    `not_post_quantum` rather than as unsigned, because it is signed.
    """
    if authorization.get("schema") != SCHEMA:
        return "not_signed"
    verified = _verifies(authorization, signers)
    if verified is False:
        return "not_signed"
    if allowed_algorithms is not None:
        signature = authorization.get("signature")
        algorithm = signature.get("alg") if isinstance(signature, Mapping) else None
        if algorithm not in allowed_algorithms:
            return "not_post_quantum"
    if verified is None:
        return "no_standing"
    same = (
        authorization.get("principal") == principal
        and authorization.get("contract_id") == contract_id
        and canonical(authorization.get("arguments")) == canonical(dict(arguments))
    )
    if not same:
        return "other_action"
    issued, expires = authorization.get("issued_at_ms"), authorization.get("expires_at_ms")
    if type(issued) is not int or type(expires) is not int:
        return "not_signed"
    if issued > now_ms:
        return "not_yet"
    if now_ms >= expires:
        return "expired"
    if authorization.get("id") in used:
        return "used"
    return ""


def _for_this_step(
    authorization: Authorization,
    principal: str,
    contract_id: str,
    arguments: Mapping[str, Any],
) -> bool:
    try:
        same = canonical(authorization.get("arguments")) == canonical(dict(arguments))
    except (TypeError, ValueError):
        return False
    return (
        same
        and authorization.get("principal") == principal
        and authorization.get("contract_id") == contract_id
    )


def find(
    authorizations: Sequence[Authorization],
    signers: Sequence[Signer],
    principal: str,
    contract_id: str,
    arguments: Mapping[str, Any],
    now_ms: int,
    used: Sequence[str] = (),
    allowed_algorithms: Sequence[str] | None = None,
) -> tuple[str | None, str]:
    """Return the id of an authorization that holds for this step, and why none does."""
    nearest = -1
    for authorization in authorizations:
        if not _for_this_step(authorization, principal, contract_id, arguments):
            continue
        why = why_not(
            authorization, signers, principal, contract_id, arguments, now_ms, used,
            allowed_algorithms,
        )
        if not why:
            return str(authorization["id"]), ""
        nearest = max(nearest, WHY.index(why))
    if nearest >= 0:
        return None, WHY[nearest]
    return None, "other_action" if authorizations else NONE_PRESENTED
