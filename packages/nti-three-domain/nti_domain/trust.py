"""Which issuers a receiving organization accepts, and which of their keys.

`nti-conformance` is given a public key by its caller and says whether the bytes
verify under it. That is the right shape for a conformance tool and the wrong
shape for an organization: the question is not "does this verify under this key"
but "did this come from a party I accept, under a key that was valid when it
signed". This module answers the second question and keeps the first untouched.

Schema, `nti.trust.issuers/1`:

    {"schema": "nti.trust.issuers/1",
     "policy_id": "org-b:accepted-issuers:2026-12",
     "issuers": [
       {"issuer_id": "org:alpha",
        "keys": [
          {"key_id": "sha256:...", "public_key": "<hex>",
           "not_before": "2026-01-01T00:00:00Z", "not_after": null,
           "status": "active" | "retired" | "revoked",
           "revoked_at": null, "superseded_by": null}]}]}

A revoked key does not invalidate receipts it signed before the revocation: the
signature was good when it was made, and pretending otherwise would rewrite
history. It does stop new receipts, which is what revocation is for. A key that
was revoked before the receipt was issued is a failure, and the reason says so
rather than reporting a generic rejection.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from nti_conformance.canonical import DuplicateKeyError, key_id as compute_key_id, loads_strict

SCHEMA = "nti.trust.issuers/1"
STATUSES = ("active", "retired", "revoked")

TRUSTED = "trusted"
UNKNOWN_ISSUER = "issuer_not_in_trust_store"
UNKNOWN_KEY = "key_not_registered_for_issuer"
REVOKED_BEFORE = "key_revoked_before_issue"
NOT_YET_VALID = "key_not_yet_valid"
EXPIRED_BEFORE = "key_expired_before_issue"
MALFORMED = "malformed_trust_store"
KEY_MISMATCH = "signing_key_id_does_not_match_trusted_key"
AUTHORITY_NOT_CONSTRAINED = "issuer_authority_not_constrained"
AUTHORITY_GRANTED = "issuer_authorized_for_action"
AUTHORITY_DENIED = "issuer_not_authorized_for_action"
AUTHORITY_MEMBERS = frozenset({"capabilities", "actors"})


class TrustStoreError(ValueError):
    pass


@dataclass(frozen=True)
class KeyRecord:
    issuer_id: str
    key_id: str
    public_key: bytes
    status: str
    not_before: datetime | None
    not_after: datetime | None
    revoked_at: datetime | None
    superseded_by: str | None


@dataclass(frozen=True)
class Resolution:
    """The answer to "may this issuer's key be used for this receipt".

    `ok` is about trust, not about cryptography. A resolution that is not ok
    never becomes a PASS, whatever the signature says.
    """

    ok: bool
    reason: str
    issuer_id: str | None = None
    key: KeyRecord | None = None
    detail: str = ""


@dataclass(frozen=True)
class Authority:
    """The answer to "may this issuer speak for this actor and capability?".

    `authorized` is `None` when the issuer record carries no authority scope.
    That is the legacy key-recognition-only behaviour, and the record says so
    rather than pretending the question was answered. It is never `None` when a
    scope is present.
    """

    authorized: bool | None
    reason: str
    detail: str = ""


def _timestamp(value) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TrustStoreError(f"{value!r} is not an RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TrustStoreError(f"{value!r} is not an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise TrustStoreError(f"{value!r} carries no timezone, so it names no instant")
    return parsed


def load(path: str | Path) -> dict:
    raw = Path(path).read_text(encoding="utf-8")
    try:
        store = loads_strict(raw)
    except DuplicateKeyError as exc:
        raise TrustStoreError(f"trust store carries {exc.key!r} twice: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise TrustStoreError(f"trust store is not JSON: {exc}") from exc
    return validate(store)


def _validate_authority(issuer: dict) -> None:
    """Refuse a malformed issuer authority scope before it is ever consulted.

    Key recognition and issuer authority are separate questions. The scope is
    optional for compatibility: absent means key recognition only. When present,
    it names the actors and capabilities the issuer may speak for; a list is an
    allow-list, `"*"` is a wildcard, and an absent member leaves that dimension
    unconstrained.
    """
    scope = issuer.get("authority")
    if scope is None:
        return
    if not isinstance(scope, dict):
        raise TrustStoreError(f"issuer {issuer['issuer_id']!r} authority must be an object")
    unknown = set(scope) - AUTHORITY_MEMBERS
    if unknown:
        raise TrustStoreError(
            f"issuer {issuer['issuer_id']!r} authority carries unknown members: {sorted(unknown)}"
        )
    for name in ("capabilities", "actors"):
        if name not in scope:
            continue
        values = scope[name]
        if not isinstance(values, list):
            raise TrustStoreError(f"issuer {issuer['issuer_id']!r} authority.{name} must be a list")
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise TrustStoreError(
                    f"issuer {issuer['issuer_id']!r} authority.{name} has a blank or non-string entry"
                )


def validate(store: dict) -> dict:
    if not isinstance(store, dict):
        raise TrustStoreError("trust store is not an object")
    if store.get("schema") != SCHEMA:
        raise TrustStoreError(f"trust store schema is {store.get('schema')!r}, expected {SCHEMA}")
    issuers = store.get("issuers")
    if not isinstance(issuers, list) or not issuers:
        raise TrustStoreError("trust store names no issuers")
    seen: set[str] = set()
    for issuer in issuers:
        if not isinstance(issuer, dict) or not isinstance(issuer.get("issuer_id"), str):
            raise TrustStoreError("every issuer needs an issuer_id")
        if issuer["issuer_id"] in seen:
            raise TrustStoreError(f"issuer {issuer['issuer_id']!r} appears twice")
        seen.add(issuer["issuer_id"])
        _validate_authority(issuer)
        keys = issuer.get("keys")
        if not isinstance(keys, list) or not keys:
            raise TrustStoreError(f"issuer {issuer['issuer_id']!r} has no keys")
        for entry in keys:
            if not isinstance(entry, dict):
                raise TrustStoreError("every key entry is an object")
            if entry.get("status") not in STATUSES:
                raise TrustStoreError(f"key status {entry.get('status')!r} is not one of {STATUSES}")
            try:
                public = bytes.fromhex(entry.get("public_key") or "")
            except ValueError as exc:
                raise TrustStoreError(f"key {entry.get('key_id')!r} is not hex") from exc
            if not public:
                raise TrustStoreError("a key entry has no public_key")
            declared = entry.get("key_id")
            if not isinstance(declared, str) or not declared.startswith("sha256:"):
                raise TrustStoreError("every key entry needs a sha256: key_id")
            # A trust store that mislabels its own keys is a configuration error
            # waiting to become a security finding, so it is refused here.
            if compute_key_id(public) != declared:
                raise TrustStoreError(
                    f"key_id {declared} does not match the public key it labels "
                    f"({compute_key_id(public)})"
                )
            _timestamp(entry.get("not_before"))
            _timestamp(entry.get("not_after"))
            _timestamp(entry.get("revoked_at"))
    return store


def records(store: dict) -> list[KeyRecord]:
    out = []
    for issuer in store["issuers"]:
        for entry in issuer["keys"]:
            out.append(
                KeyRecord(
                    issuer_id=issuer["issuer_id"],
                    key_id=entry["key_id"],
                    public_key=bytes.fromhex(entry["public_key"]),
                    status=entry["status"],
                    not_before=_timestamp(entry.get("not_before")),
                    not_after=_timestamp(entry.get("not_after")),
                    revoked_at=_timestamp(entry.get("revoked_at")),
                    superseded_by=entry.get("superseded_by"),
                )
            )
    return out


def resolve(store: dict, issuer_id: str | None, signing_key_id: str | None, issued_at) -> Resolution:
    """Find the key this receipt claims to be signed with, and decide whether it may be used."""
    if not issuer_id:
        return Resolution(False, UNKNOWN_ISSUER, detail="the receipt names no signer")
    if not signing_key_id:
        return Resolution(False, UNKNOWN_KEY, issuer_id, detail="the receipt names no signing_key_id")
    entry = next((item for item in store["issuers"] if item["issuer_id"] == issuer_id), None)
    if entry is None:
        return Resolution(
            False, UNKNOWN_ISSUER, issuer_id,
            detail=f"{issuer_id!r} is not in {store.get('policy_id')!r}",
        )
    record = next((item for item in records(store) if item.key_id == signing_key_id
                   and item.issuer_id == issuer_id), None)
    if record is None:
        return Resolution(
            False, UNKNOWN_KEY, issuer_id,
            detail=f"{signing_key_id} is not registered for {issuer_id!r}",
        )
    try:
        moment = _timestamp(issued_at)
    except TrustStoreError as exc:
        return Resolution(False, NOT_YET_VALID, issuer_id, record,
                          f"the receipt's issued_at cannot be read: {exc}")
    if moment is None:
        return Resolution(False, NOT_YET_VALID, issuer_id, record,
                          "issued_at is not an RFC 3339 timestamp, so key validity cannot be decided")
    if record.not_before and moment < record.not_before:
        return Resolution(False, NOT_YET_VALID, issuer_id, record,
                          f"the key becomes valid at {record.not_before.isoformat()}, "
                          f"the receipt is dated {moment.isoformat()}")
    if record.not_after and moment > record.not_after:
        return Resolution(False, EXPIRED_BEFORE, issuer_id, record,
                          f"the key expired at {record.not_after.isoformat()}, "
                          f"the receipt is dated {moment.isoformat()}")
    if record.revoked_at and moment >= record.revoked_at:
        return Resolution(False, REVOKED_BEFORE, issuer_id, record,
                          f"the key was revoked at {record.revoked_at.isoformat()}, "
                          f"the receipt is dated {moment.isoformat()}")
    detail = ""
    if record.status == "revoked":
        detail = (
            f"the key was revoked at {record.revoked_at.isoformat() if record.revoked_at else 'an unstated time'}, "
            "after this receipt was issued: the signature stands and no new receipt may use it"
        )
    elif record.status == "retired":
        detail = "the key is retired: receipts issued while it was active still verify"
    return Resolution(True, TRUSTED, issuer_id, record, detail)


def authority(
    store: dict,
    issuer_id: str | None,
    actor: str | None,
    capability: str | None,
) -> Authority:
    """Whether an accepted issuer may speak for this actor and capability.

    This is deliberately separate from `resolve`. A key can be recognised and
    valid while the issuer's authority scope excludes the action; the receiver
    then refuses for an authority reason, not a signature or key reason. An
    issuer record without a scope returns `authorized=None`: the receiver did
    not state an issuer-level authority rule, so it must not be reported as one.
    """
    if not issuer_id:
        return Authority(False, UNKNOWN_ISSUER, "the receipt names no signer")
    issuer = next(
        (item for item in store.get("issuers", []) if item["issuer_id"] == issuer_id), None
    )
    if issuer is None:
        return Authority(
            False,
            UNKNOWN_ISSUER,
            f"{issuer_id!r} is not in {store.get('policy_id')!r}",
        )
    scope = issuer.get("authority")
    if scope is None:
        return Authority(
            None,
            AUTHORITY_NOT_CONSTRAINED,
            "the issuer record carries no authority scope; only its key was recognised",
        )

    def allows(values, value) -> bool:
        if values is None:
            return True
        return "*" in values or (isinstance(value, str) and value in values)

    capability_ok = allows(scope.get("capabilities"), capability)
    actor_ok = allows(scope.get("actors"), actor)
    if capability_ok and actor_ok:
        return Authority(
            True,
            AUTHORITY_GRANTED,
            f"{issuer_id!r} is scoped for capability {capability!r} and actor {actor!r}",
        )
    problems = []
    if not capability_ok:
        problems.append(f"capability {capability!r} is outside {scope.get('capabilities')!r}")
    if not actor_ok:
        problems.append(f"actor {actor!r} is outside {scope.get('actors')!r}")
    return Authority(False, AUTHORITY_DENIED, "; ".join(problems))
