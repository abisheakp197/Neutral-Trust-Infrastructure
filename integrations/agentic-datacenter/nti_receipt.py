"""PQ-signed, Merkle-rooted receipts for gate decisions.

The Rust core has the two primitives this needs but no receipt type that joins
them: ML-DSA-87 sign/verify on `PqcKeyPair`/`PqcVerifier`, and the RFC 6962
audit tree in `ube_foundation::merkle`. This module fixes a receipt shape that
binds a decision's inputs to its verdict and makes it checkable by a third
party holding only the issuer's public key.

The tree is RFC 6962 in shape (ordered leaves, odd node promoted unchanged,
never duplicated) but uses this project's domain prefixes, `nti-s5-leaf-v1:`
and `nti-s5-node-v1:`, not RFC 6962's `0x00`/`0x01`. That is what the Rust
implementation does, so a verifier using the raw RFC prefixes would reject
roots this project produces. The prefixes are written into the receipt and a
verifier refuses a receipt naming any other pair.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

import nti_algorithms
import rfc3161

SCHEMA = "nti.receipt.pq/3"
SCHEMA_V4 = "nti.receipt.pq/4"
SCHEMA_V5 = "nti.receipt.pq/5"
AUTHORITY_SCHEMA = "nti.authority/1"
LEGACY_SCHEMAS = frozenset({"nti.receipt.pq/2"})
LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"
ALGORITHM = nti_algorithms.DEFAULT


def canonical_bytes(value: Any) -> bytes:
    """UTF-8 JSON with sorted keys and no whitespace: what gets signed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _leaf_digest(event_hash_hex: str) -> bytes:
    if len(event_hash_hex) != 64:
        raise ValueError(f"leaf must be a 32-byte hex digest, got {len(event_hash_hex)} chars")
    return hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(event_hash_hex)).digest()


def _node_digest(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX.encode() + left + right).digest()


def merkle_root(leaves: list[str]) -> str:
    """Root over ordered leaf digests, matching `ube_foundation::merkle`."""
    if not leaves:
        raise ValueError("no leaves: an empty tree has no root")
    level = [_leaf_digest(leaf) for leaf in leaves]
    while len(level) > 1:
        nxt = [_node_digest(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def receipt_leaves(
    request: dict[str, Any],
    nti_request: dict[str, Any],
    nti_response: dict[str, Any],
    decision: dict[str, Any],
) -> list[str]:
    """What the root commits to: the gate's input, the engine's input and answer, the verdict."""
    return [
        sha256_hex(canonical_bytes(request)),
        sha256_hex(canonical_bytes(nti_request)),
        sha256_hex(canonical_bytes(nti_response)),
        sha256_hex(canonical_bytes(decision)),
    ]


def build(
    *,
    request: dict[str, Any],
    nti_request: dict[str, Any],
    nti_response: dict[str, Any],
    decision: dict[str, Any],
    signing_key: Any,
    correlation_id: str | None = None,
    recorded_at: str | None = None,
    anchor_token: bytes | None = None,
    algorithm: str | None = None,
) -> dict[str, Any]:
    """Return a signed receipt.

    `signing_key` is an `ube_foundation.PqcKeyPair` (ML-DSA-87, the default) or
    an `ube_foundation.Ed25519KeyPair`. `algorithm` names which, and must agree
    with the key: the receipt records the name it was signed under, and a
    verifier refuses a receipt whose name it cannot check.

    Version 2 adds `diagnostics`: what the engine established about each link of
    the delegation chain, including whether a status check was attempted. A
    verdict alone cannot show that a check took place, and a check never
    attempted produces the same verdict as one that could not establish status.

    `correlation_id` names the step this receipt answers, inside the signature,
    so a bundle can match receipts to what happened without trusting the file
    they arrived in.

    `anchor_token` is a DER RFC 3161 timestamp over the body, from a timestamp
    authority the issuer does not control. It closes what `recorded_at` cannot:
    the issuer can backdate its own timestamp, and cannot backdate a token the
    TSA signed. The imprint covers the body before the anchor is added, and the
    anchor is inside the signature, so neither can be swapped without breaking
    the other.

    Version 3 adds `recorded_at` inside the signed body. Without it a receipt
    says a decision was made but not when, which leaves the reporting window to
    whoever holds the file. It defaults to now, in UTC, and a caller replaying a
    recorded session can pass the time that session simulated.
    """
    leaves = receipt_leaves(request, nti_request, nti_response, decision)
    body: dict[str, Any] = {
        "schema": SCHEMA,
        "recorded_at": recorded_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        # Inside the signed body: a receipt a caller can re-label belongs to no
        # particular step, and their verify-receipts matches by correlation_id.
        "correlation_id": correlation_id,
        "merkle_domain": {"leaf_prefix": LEAF_PREFIX, "node_prefix": NODE_PREFIX},
        "leaves": leaves,
        "merkle_root": merkle_root(leaves),
        "decision": decision,
        "diagnostics": nti_response.get("chain"),
    }
    if anchor_token is not None:
        parsed = rfc3161.parse_token(anchor_token)
        body["anchor"] = {
            "kind": "rfc3161",
            "imprint": rfc3161.imprint(body),
            "gen_time": parsed["gen_time"],
            "token_b64": base64.b64encode(anchor_token).decode("ascii"),
        }

    signer = nti_algorithms.signer(signing_key, algorithm)
    body["signature"] = {
        "alg": signer.algorithm,
        "key_id": signer.key_id(),
        "value": signer.sign(canonical_bytes(body)),
    }
    return body


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _verify_v3(
    receipt: dict[str, Any],
    verifier: Any,
    tsa_certificate_pem: bytes | str | None = None,
) -> list[str]:
    """Check a receipt against a public key. Returns failures; empty means valid.

    `verifier` is an `ube_foundation.PqcVerifier` (ML-DSA-87) or
    `nti_algorithms.verifier(...)` for another algorithm; neither needs a secret
    key. The algorithm comes from the receipt, so a receipt naming an algorithm
    this build cannot check is refused, never half-checked.
    """
    failures: list[str] = []

    schema = receipt.get("schema")
    if schema != SCHEMA and schema not in LEGACY_SCHEMAS:
        failures.append(f"schema is {schema!r}, expected {SCHEMA!r}")
        return failures
    if schema == SCHEMA and not _valid_timestamp(receipt.get("recorded_at")):
        failures.append(f"recorded_at is {receipt.get('recorded_at')!r}, expected an RFC 3339 UTC timestamp")
        return failures

    domain = receipt.get("merkle_domain") or {}
    if domain.get("leaf_prefix") != LEAF_PREFIX or domain.get("node_prefix") != NODE_PREFIX:
        failures.append("merkle_domain does not name this project's prefixes")
        return failures

    leaves = receipt.get("leaves")
    if not isinstance(leaves, list) or not leaves:
        failures.append("receipt carries no leaves")
        return failures
    try:
        expected_root = merkle_root(leaves)
    except ValueError as error:
        failures.append(f"leaves are malformed: {error}")
        return failures
    if receipt.get("merkle_root") != expected_root:
        failures.append(f"merkle root is {receipt.get('merkle_root')}, recomputed {expected_root}")

    signature = receipt.get("signature") or {}
    try:
        named = nti_algorithms.resolve(signature.get("alg"))
        checker = nti_algorithms.adapt(verifier)
    except (nti_algorithms.UnknownAlgorithm, TypeError) as error:
        failures.append(str(error))
        return failures
    if checker.algorithm != named.name:
        failures.append(f"receipt is signed with {named.name}, verifier implements {checker.algorithm}")
        return failures
    if not named.implemented:
        failures.append(
            f"{named.name} is registered but this build cannot verify it; "
            "a receipt naming it is refused rather than half-checked"
        )
        return failures
    if signature.get("key_id") != checker.key_id():
        failures.append("receipt was signed by a key other than the one supplied")

    body = {key: value for key, value in receipt.items() if key != "signature"}
    if not checker.verify(canonical_bytes(body), signature.get("value", "")):
        failures.append(f"{named.name} signature does not verify over the receipt body")

    if "anchor" in receipt:
        without_anchor = {key: value for key, value in body.items() if key != "anchor"}
        failures.extend(rfc3161.verify_anchor(receipt, without_anchor, tsa_certificate_pem))

    return failures


# --- nti.receipt.pq/4 -------------------------------------------------------
#
# The /4 envelope names what the action was, what the engine decided, and what
# the engine established about the grant's status, in six fields an executor can
# read without knowing this code: receipt_id, issued_at, action, decision,
# observed_status, signing_key_id, merkle_root, signature.
#
# /3 leaves are four digests the receipt carries. /4 does not carry them: the
# root is computed from four components that are themselves in the receipt, so a
# verifier recomputes it from what it was given rather than trusting a list.
# That is the whole reason /4 can be read by an implementation that has never
# seen this file.

V4_DECISIONS = frozenset({"Allow", "Deny"})
V4_ACTION_KEYS = ("actor", "capability_id", "capability_token_ref", "payload_hash", "signer_id")
V4_STATUS_KEYS = (
    "reported_mode",
    "reason_code",
    "source_id",
    "response_digest",
    "revoked_at",
    "recorded_at",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def v4_leaves(
    action: dict[str, Any],
    decision: str,
    observed_status: dict[str, Any],
    receipt_id: str,
    issued_at: str,
) -> list[str]:
    """The four digests the root commits to. Every input is inside the receipt."""
    return [
        sha256_hex(canonical_bytes(action)),
        sha256_hex(canonical_bytes({"decision": decision})),
        sha256_hex(canonical_bytes(observed_status)),
        sha256_hex(canonical_bytes({"receipt_id": receipt_id, "issued_at": issued_at})),
    ]


V5_AUTHORITY_KEYS = (
    "schema",
    "authorization_id",
    "authorizer_id",
    "authorizer_key_id",
    "approved_effect_digest",
    "scope",
    "authorized_at",
    "expires_at",
    "signature",
)


def authority_body(authority: dict[str, Any]) -> dict[str, Any]:
    """The authority as it stands before it is signed or named.

    Both the signature and the name it is given are derived from this, so the
    id is stable whether or not those two members are present yet.
    """
    return {
        key: value
        for key, value in authority.items()
        if key not in ("signature", "authorization_id")
    }


def authority_id(authority: dict[str, Any]) -> str:
    """Content address of an authority, so a receipt can name one."""
    return "sha256:" + sha256_hex(canonical_bytes(authority_body(authority)))


def signed_authority_bytes(authority: dict[str, Any]) -> bytes:
    """What the authoriser's key signed: everything except the signature, name included."""
    return canonical_bytes({key: value for key, value in authority.items() if key != "signature"})


def build_authority(
    *,
    authorizer_id: str,
    approved_effect_digest: str,
    signing_key: Any,
    scope: dict[str, Any] | None = None,
    authorized_at: str | None = None,
    expires_at: str | None = None,
    algorithm: str | None = None,
) -> dict[str, Any]:
    """A signed statement that one effect was permitted, before it ran.

    This is the document the /5 authority slot carries. It is signed by the
    authoriser, not by the gate, which is what makes the fifth leaf worth
    committing to: the root then covers permission, not only the claim that a
    permission was used.
    """
    if not isinstance(approved_effect_digest, str) or len(approved_effect_digest) != 64:
        raise ValueError("approved_effect_digest must be a sha256 hex digest")
    authorized_at = authorized_at or _now()
    body: dict[str, Any] = {
        "schema": AUTHORITY_SCHEMA,
        "authorizer_id": authorizer_id,
        "approved_effect_digest": approved_effect_digest,
        "scope": dict(scope or {}),
        "authorized_at": authorized_at,
        "expires_at": expires_at,
    }
    signer = nti_algorithms.signer(signing_key, algorithm)
    body["authorizer_key_id"] = signer.key_id()
    body["authorization_id"] = authority_id(body)
    body["signature"] = {"alg": signer.algorithm, "value": signer.sign(signed_authority_bytes(body))}
    return body


def v5_leaves(
    action: dict[str, Any],
    decision: str,
    observed_status: dict[str, Any],
    receipt_id: str,
    issued_at: str,
    authority: dict[str, Any],
) -> list[str]:
    """The /4 leaves plus the authority the action was taken under."""
    return v4_leaves(action, decision, observed_status, receipt_id, issued_at) + [
        sha256_hex(canonical_bytes(authority))
    ]


def build_v5(
    *,
    action: dict[str, Any],
    decision: str,
    observed_status: dict[str, Any],
    authority: dict[str, Any],
    signing_key: Any,
    receipt_id: str | None = None,
    issued_at: str | None = None,
    algorithm: str | None = None,
    diagnostics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """/4 with a fifth leaf: the authority the action was taken under.

    Everything /4 promises still holds; the difference is that the root now
    commits to the permission as well as to the action, so a receipt cannot
    present itself as authorised by editing or omitting the authority after the
    gate signed.
    """
    missing = [key for key in V5_AUTHORITY_KEYS if key not in authority]
    if missing:
        raise ValueError(f"authority is missing {', '.join(missing)}")
    if authority.get("schema") != AUTHORITY_SCHEMA:
        raise ValueError(f"authority.schema is {authority.get('schema')!r}, expected {AUTHORITY_SCHEMA}")
    if authority_id(authority) != authority.get("authorization_id"):
        raise ValueError("authority.authorization_id is not the digest of the authority")
    receipt = build_v4(
        action=action, decision=decision, observed_status=observed_status,
        signing_key=signing_key, receipt_id=receipt_id, issued_at=issued_at,
        algorithm=algorithm, diagnostics=diagnostics,
    )
    receipt["schema"] = SCHEMA_V5
    receipt["authority"] = dict(authority)
    receipt["merkle_root"] = merkle_root(v5_leaves(
        receipt["action"], receipt["decision"], receipt["observed_status"],
        receipt["receipt_id"], receipt["issued_at"], receipt["authority"],
    ))
    body = {key: value for key, value in receipt.items() if key != "signature"}
    signer = nti_algorithms.signer(signing_key, algorithm)
    receipt["signature"] = {"alg": signer.algorithm, "value": signer.sign(canonical_bytes(body))}
    return receipt


def build_v4(
    *,
    action: dict[str, Any],
    decision: str,
    observed_status: dict[str, Any],
    signing_key: Any,
    receipt_id: str | None = None,
    issued_at: str | None = None,
    algorithm: str | None = None,
    diagnostics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a signed nti.receipt.pq/4 receipt.

    `action` carries actor, capability_id, capability_token_ref, payload_hash and
    signer_id. `signer_id` names the operator that ran the signer, so a reader
    can compare it with the operator in `actor` without trusting a manifest.

    `observed_status` carries reported_mode, reason_code, source_id,
    response_digest, revoked_at and recorded_at.

    `decision` is the enforcement outcome: Allow or Deny. Whether the evidence
    behind it can be trusted is not the issuer's claim, so it is not in here;
    a verifier reports it as an evidence verdict (PASS, FAIL or INCONCLUSIVE).
    """
    if decision not in V4_DECISIONS:
        raise ValueError(f"decision must be one of {sorted(V4_DECISIONS)}, got {decision!r}")
    missing = [key for key in V4_ACTION_KEYS if key not in action]
    if missing:
        raise ValueError(f"action is missing {', '.join(missing)}")
    digest = action.get("payload_hash")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("action.payload_hash must be a sha256 hex digest")
    missing = [key for key in V4_STATUS_KEYS if key not in observed_status]
    if missing:
        raise ValueError(f"observed_status is missing {', '.join(missing)}")
    if not _valid_timestamp(observed_status.get("recorded_at")):
        raise ValueError("observed_status.recorded_at must be an RFC 3339 timestamp")

    receipt_id = receipt_id or str(uuid.uuid4())
    issued_at = issued_at or _now()

    body: dict[str, Any] = {
        "schema": SCHEMA_V4,
        "receipt_id": receipt_id,
        "issued_at": issued_at,
        "action": dict(action),
        "decision": decision,
        "observed_status": dict(observed_status),
        "merkle_root": merkle_root(v4_leaves(action, decision, observed_status, receipt_id, issued_at)),
    }
    # Optional, and outside the Merkle root: the root commits to the three
    # semantic components and the receipt's identity, while `diagnostics` keeps
    # a detailed chain that an executor does not need. It is still inside the
    # signature, so it cannot be edited after signing.
    if diagnostics is not None:
        body["diagnostics"] = diagnostics
    signer = nti_algorithms.signer(signing_key, algorithm)
    body["signing_key_id"] = signer.key_id()
    body["signature"] = {
        "alg": signer.algorithm,
        "value": signer.sign(canonical_bytes(body)),
    }
    return body


def _common_failures(receipt: dict[str, Any]) -> list[str]:
    """The checks that do not depend on which schema version this is."""
    failures: list[str] = []

    receipt_id = receipt.get("receipt_id")
    issued_at = receipt.get("issued_at")
    if not isinstance(receipt_id, str) or not receipt_id.strip():
        failures.append("receipt_id is missing")
    if not _valid_timestamp(issued_at):
        failures.append(f"issued_at is {issued_at!r}, expected an RFC 3339 timestamp")

    action = receipt.get("action")
    if not isinstance(action, dict):
        failures.append("action is missing")
        return failures
    for key in V4_ACTION_KEYS:
        if not action.get(key):
            failures.append(f"action.{key} is missing")
    digest = action.get("payload_hash")
    if isinstance(digest, str) and len(digest) != 64:
        failures.append("action.payload_hash is not a sha256 hex digest")

    decision = receipt.get("decision")
    if decision not in V4_DECISIONS:
        failures.append(f"decision is {decision!r}, expected Allow or Deny")

    status = receipt.get("observed_status")
    if not isinstance(status, dict):
        failures.append("observed_status is missing")
        return failures
    if "diagnostics" in receipt and not isinstance(receipt["diagnostics"], dict):
        failures.append("diagnostics is present but is not an object")
    for key in V4_STATUS_KEYS:
        if key not in status:
            failures.append(f"observed_status.{key} is missing")
    return failures


def _authority_failures(receipt: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    authority = receipt.get("authority")
    if not isinstance(authority, dict):
        failures.append("a /5 receipt carries no authority block")
        return failures
    missing = [key for key in V5_AUTHORITY_KEYS if key not in authority]
    if missing:
        failures.append(f"authority is missing {', '.join(missing)}")
        return failures
    if authority.get("schema") != AUTHORITY_SCHEMA:
        failures.append(
            f"authority.schema is {authority.get('schema')!r}, expected {AUTHORITY_SCHEMA}"
        )
    digest = authority.get("approved_effect_digest")
    if not isinstance(digest, str) or len(digest) != 64:
        failures.append("authority.approved_effect_digest is not a sha256 hex digest")
    if "scope" in authority and not isinstance(authority.get("scope"), dict):
        failures.append("authority.scope is present but is not an object")
    if not _valid_timestamp(authority.get("authorized_at")):
        failures.append("authority.authorized_at must be an RFC 3339 timestamp")
    expires_at = authority.get("expires_at")
    if expires_at is not None and not _valid_timestamp(expires_at):
        failures.append("authority.expires_at must be an RFC 3339 timestamp or null")
    try:
        recomputed = authority_id(authority)
    except (TypeError, ValueError) as error:
        failures.append(f"authority cannot be named: {error}")
        return failures
    if authority.get("authorization_id") != recomputed:
        failures.append(
            f"authority.authorization_id is {authority.get('authorization_id')}, recomputed {recomputed}"
        )
    return failures


def _check_signature(receipt: dict[str, Any], verifier: Any, failures: list[str]) -> None:
    signature = receipt.get("signature") or {}
    try:
        named = nti_algorithms.resolve(signature.get("alg"))
        checker = nti_algorithms.adapt(verifier)
    except (nti_algorithms.UnknownAlgorithm, TypeError) as error:
        failures.append(str(error))
        return
    if checker.algorithm != named.name:
        failures.append(f"receipt is signed with {named.name}, verifier implements {checker.algorithm}")
        return
    if not named.implemented:
        failures.append(
            f"{named.name} is registered but this build cannot verify it; "
            "a receipt naming it is refused rather than half-checked"
        )
        return
    if receipt.get("signing_key_id") != checker.key_id():
        failures.append("receipt was signed by a key other than the one supplied")

    body = {key: value for key, value in receipt.items() if key != "signature"}
    if not checker.verify(canonical_bytes(body), signature.get("value", "")):
        failures.append(f"{named.name} signature does not verify over the receipt body")


def _verify_v4(receipt: dict[str, Any], verifier: Any) -> list[str]:
    failures = _common_failures(receipt)
    if failures:
        return failures

    if "authority" in receipt:
        # A /4 root does not cover an authority block, so a receipt carrying one
        # under the /4 name would be claiming a property its root cannot give it.
        return [
            "a nti.receipt.pq/4 receipt carries an authority block; authority is committed "
            "to by nti.receipt.pq/5 and a /4 root does not cover it"
        ]

    action = receipt["action"]
    status = receipt["observed_status"]
    try:
        expected_root = merkle_root(v4_leaves(
            action, receipt["decision"], status, receipt["receipt_id"], receipt["issued_at"]
        ))
    except ValueError as error:
        return [f"receipt cannot be rooted: {error}"]
    if receipt.get("merkle_root") != expected_root:
        failures.append(f"merkle root is {receipt.get('merkle_root')}, recomputed {expected_root}")

    # The signature is checked even when the root already failed: a receipt that
    # was edited after signing fails both, and the second message says which edit.
    _check_signature(receipt, verifier, failures)
    return failures


def _verify_v5(receipt: dict[str, Any], verifier: Any) -> list[str]:
    failures = _common_failures(receipt) + _authority_failures(receipt)
    if failures:
        return failures

    action = receipt["action"]
    status = receipt["observed_status"]
    authority = receipt["authority"]
    try:
        expected_root = merkle_root(v5_leaves(
            action, receipt["decision"], status, receipt["receipt_id"], receipt["issued_at"],
            authority,
        ))
    except ValueError as error:
        return [f"receipt cannot be rooted: {error}"]
    if receipt.get("merkle_root") != expected_root:
        failures.append(f"merkle root is {receipt.get('merkle_root')}, recomputed {expected_root}")

    _check_signature(receipt, verifier, failures)
    return failures


def verify(
    receipt: dict[str, Any],
    verifier: Any,
    tsa_certificate_pem: bytes | str | None = None,
) -> list[str]:
    """Check a receipt against a public key. Returns failures; empty means valid.

    /5 and /4 are checked field by field against the shape above, and differ only
    in the number of leaves the root covers. /3 and /2 are checked by the earlier
    procedure, which carries leaves and a Merkle domain; they are still accepted
    so that receipts already issued keep verifying.
    """
    if receipt.get("schema") == SCHEMA_V5:
        return _verify_v5(receipt, verifier)
    if receipt.get("schema") == SCHEMA_V4:
        return _verify_v4(receipt, verifier)
    return _verify_v3(receipt, verifier, tsa_certificate_pem)


def evidence_verdict(receipt: dict[str, Any], verifier: Any) -> str:
    """PASS, FAIL or INCONCLUSIVE: whether the evidence can be trusted.

    This is the verifier's finding, not the issuer's claim. `decision` says what
    the engine enforced; this says whether the record of it holds up.
    """
    known = {SCHEMA, SCHEMA_V4} | set(LEGACY_SCHEMAS)
    if receipt.get("schema") not in known:
        return "INCONCLUSIVE"
    try:
        failures = verify(receipt, verifier)
    except Exception:
        return "INCONCLUSIVE"
    if not failures:
        return "PASS"
    text = " ".join(failures)
    undecidable = ("cannot verify", "unknown algorithm", "does not implement", "is missing", "expected")
    return "INCONCLUSIVE" if any(marker in text for marker in undecidable) else "FAIL"
