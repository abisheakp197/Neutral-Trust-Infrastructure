"""When a verifier applied a revocation to its own state, as a signed record.

The authority's `revoked_at` says when the authority claims the grant ended. It
says nothing about what a particular verifier had done about it. Those are two
different facts, and only the second one can order a verifier's own decision
against a revocation:

    revoked_at   the authority's claim, in evidence the authority signed
    applied_at   this verifier's authenticated time for applying that claim

Comparing `revoked_at` with the decision's `issued_at` compares two claims made
by other parties. It cannot establish that a verifier had the revocation at the
instant it decided, and it fails an earlier decision for a withdrawal that
happened afterwards. This module carries the missing fact: a record signed by
the verifier that says which revocation it applied, to which authority record,
at which time, and on what clock.

What the record establishes and what it does not:

* it establishes, when the signature verifies under a key the receiver already
  trusts and the references bind, that this verifier wrote this timestamp;
* it does not establish that the verifier was honest, that its clock was right
  beyond the uncertainty it declares, or that an unsigned timestamp is worth
  anything -- an unsigned record is rejected, never read for its time;
* it does not move any evidence verdict. A receipt's bytes, signature, Merkle
  root and authority answer are unchanged by it.

The order of application is decided against a named instant, so the same record
can answer "applied before" for one instant and "applied after" for another.
Clock uncertainty is part of the comparison: an application whose uncertainty
window spans the instant does not establish an order, and the answer is
`order_indeterminate` rather than a guess.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .canonical import canonical_bytes

SCHEMA = "nti.revocation.application/1"
ALG = "ML-DSA-87"

# Applied before the instant the decision was taken: the verifier had the
# revocation in hand and decided anyway.
APPLIED_BEFORE = "applied_before_instant"
# Applied after it: the decision stood for the instant it answered, and the
# authority's later claim does not retract it.
APPLIED_AFTER = "applied_after_instant"
# A record was supplied and cannot carry the weight: unsigned, wrong signer,
# bound to another revocation, or its uncertainty spans the instant.
ORDER_INDETERMINATE = "order_indeterminate"
# Two authentic records disagree about when it was applied.
ORDER_CONFLICTING = "order_conflicting"
# No record was supplied. A revocation is in play and nothing orders it against
# the verifier's own state, which is a gap and never a pass.
ORDER_ABSENT = "no_application_record"

ORDERS = (
    APPLIED_BEFORE,
    APPLIED_AFTER,
    ORDER_INDETERMINATE,
    ORDER_CONFLICTING,
    ORDER_ABSENT,
)

# Only clocks whose meaning is written down can be declared. A verifier that
# says "timestamp-authority" has to name the token it relies on; a verifier that
# says "verifier-clock" is believed only within the uncertainty it states.
CLOCK_SOURCES = ("verifier-clock", "hsm-counter", "timestamp-authority")

TOP_MEMBERS = frozenset({"schema", "verifier", "applied_at", "revocation", "provenance", "signature"})
VERIFIER_MEMBERS = frozenset({"id"})
REVOCATION_MEMBERS = frozenset(
    {"status_source", "status_record_digest", "authorization_id", "revoked_at", "reason_code"}
)
PROVENANCE_MEMBERS = frozenset({"clock_source", "uncertainty_seconds", "proof_digest"})
SIGNATURE_MEMBERS = frozenset({"alg", "key_id", "value"})


def _parse_instant(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _fmt(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(tz=None).isoformat().replace("+00:00", "Z")


def statement_digest(document: dict) -> str:
    """The digest a record uses to say which status statement it applied.

    Taken over the canonical body, so the reference moves if the statement is
    edited after it was signed and checked.
    """
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


def key_id(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def _meaningful(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def build(
    verifier_id: str,
    applied_at: str,
    *,
    status_source: str,
    status_record: dict,
    revoked_at: str | None = None,
    reason_code: str | None = None,
    authorization_id: str | None = None,
    clock_source: str = "verifier-clock",
    uncertainty_seconds: int = 0,
    proof_digest: str | None = None,
) -> dict:
    """The unsigned record. Sign it with `sign` before anything relies on it."""
    revocation = {
        "status_source": status_source,
        "status_record_digest": statement_digest(status_record),
        "revoked_at": revoked_at if revoked_at is not None else status_record.get("revoked_at"),
        "reason_code": reason_code,
        "authorization_id": (
            authorization_id if authorization_id is not None else status_record.get("authorization_id")
        ),
    }
    provenance: dict = {"clock_source": clock_source, "uncertainty_seconds": uncertainty_seconds}
    if proof_digest is not None:
        provenance["proof_digest"] = proof_digest
    return {
        "schema": SCHEMA,
        "verifier": {"id": verifier_id},
        "applied_at": applied_at,
        "revocation": revocation,
        "provenance": provenance,
    }


def body(document: dict) -> bytes:
    return canonical_bytes({key: value for key, value in document.items() if key != "signature"})


def sign(document: dict, secret_key: bytes, public_key: bytes) -> dict:
    """Sign the record body with the verifier's ML-DSA-87 key."""
    from dilithium_py.ml_dsa import ML_DSA_87

    verifier = document.get("verifier") if isinstance(document.get("verifier"), dict) else {}
    if not _meaningful(verifier.get("id")):
        raise ValueError("a revocation application must name the verifier that applied it")
    if "signature" in document:
        raise ValueError("the record is already signed; build a new one rather than re-signing it")
    signed = dict(document)
    signed["signature"] = {
        "alg": ALG,
        "key_id": key_id(public_key),
        "value": ML_DSA_87.sign(secret_key, body(document)).hex(),
    }
    return signed


def sign_file(document: dict, key_path: str | Path) -> dict:
    """Load a hex secret key from a file only its owner can read, then sign."""
    import stat

    mode = stat.S_IMODE(Path(key_path).stat().st_mode)
    if mode & 0o077:
        raise ValueError(f"{key_path}: signing key is mode {mode:o}; it must not be group- or world-readable")
    from dilithium_py.ml_dsa import ML_DSA_87

    try:
        secret = bytes.fromhex(Path(key_path).read_text(encoding="utf-8").strip())
    except ValueError as exc:
        raise ValueError(f"{key_path}: signing key is not hex") from exc
    return sign(document, secret, ML_DSA_87.pk_from_sk(secret))


@dataclass
class Application:
    """One verifier's records about one revocation, checked against one status statement."""

    documents: list[dict] = field(default_factory=list)
    verifier_id: str | None = None
    applied_at: datetime | None = None
    uncertainty: timedelta = timedelta(0)
    clock_source: str | None = None
    proof_digest: str | None = None
    verified: bool = False
    why: str = ""
    problems: list[str] = field(default_factory=list)
    # Every distinct application time an authentic record names, in order. More
    # than one is a conflict: this module will not pick one and call it the
    # answer.
    times: list[datetime] = field(default_factory=list)
    source: str | None = None

    @property
    def supplied(self) -> bool:
        return bool(self.documents)

    def as_dict(self) -> dict:
        return {
            "verified": self.verified,
            "verifier_id": self.verifier_id,
            "applied_at": _fmt(self.applied_at),
            "uncertainty_seconds": int(self.uncertainty.total_seconds()),
            "clock_source": self.clock_source,
            "proof_digest": self.proof_digest,
            "basis": self.why,
            "problems": list(self.problems),
            "records": len(self.documents),
        }

    def order_at(self, instant: datetime | None) -> tuple[str, str]:
        """Whether the revocation was applied before, after, or neither at `instant`."""
        if not self.supplied:
            return ORDER_ABSENT, (
                "no revocation-application record was supplied, so when this verifier applied the "
                "revocation is not established"
            )
        if not self.verified:
            return ORDER_INDETERMINATE, (
                "the revocation-application record cannot be relied on: " + (self.why or "it did not verify")
            )
        if len(self.times) > 1:
            return ORDER_CONFLICTING, (
                "two records signed by this verifier name different application times ("
                + ", ".join(sorted(_fmt(moment) or "" for moment in self.times))
                + "), so which one applied is not established"
            )
        if instant is None:
            return ORDER_INDETERMINATE, (
                "there is no evaluation instant to order the application against"
            )
        applied = self.applied_at
        assert applied is not None  # a verified record always carries one
        window = self.uncertainty
        if applied + window <= instant:
            return APPLIED_BEFORE, (
                f"this verifier recorded the revocation as applied at {_fmt(applied)} (uncertainty "
                f"±{int(window.total_seconds())}s), at or before the instant {_fmt(instant)}"
            )
        if applied - window > instant:
            return APPLIED_AFTER, (
                f"this verifier recorded the revocation as applied at {_fmt(applied)} (uncertainty "
                f"±{int(window.total_seconds())}s), after the instant {_fmt(instant)}"
            )
        return ORDER_INDETERMINATE, (
            f"the record's application time {_fmt(applied)} with uncertainty "
            f"±{int(window.total_seconds())}s spans the instant {_fmt(instant)}, so the order of "
            "the two is not established"
        )


def _structure_problems(document: dict) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["the record is not an object"]
    unknown = set(document) - TOP_MEMBERS
    if unknown:
        problems.append(f"unknown members {sorted(unknown)}")
    if document.get("schema") != SCHEMA:
        problems.append(f"schema is {document.get('schema')!r}, expected {SCHEMA!r}")
    verifier = document.get("verifier") if isinstance(document.get("verifier"), dict) else None
    if verifier is None:
        problems.append("verifier is absent or not an object")
    else:
        extra = set(verifier) - VERIFIER_MEMBERS
        if extra:
            problems.append(f"verifier carries unknown members {sorted(extra)}")
        if not _meaningful(verifier.get("id")):
            problems.append("verifier.id is absent")
    if _parse_instant(document.get("applied_at")) is None:
        problems.append("applied_at is absent, or is not an RFC 3339 instant with an offset")
    revocation = document.get("revocation") if isinstance(document.get("revocation"), dict) else None
    if revocation is None:
        problems.append("revocation is absent or not an object")
    else:
        missing = {
            "status_source",
            "status_record_digest",
            "revoked_at",
            "authorization_id",
        } - set(revocation)
        if missing:
            problems.append(f"revocation omits {sorted(missing)}")
        extra = set(revocation) - REVOCATION_MEMBERS
        if extra:
            problems.append(f"revocation carries unknown members {sorted(extra)}")
        revoked_at = revocation.get("revoked_at")
        if revoked_at is not None and _parse_instant(revoked_at) is None:
            problems.append("revocation.revoked_at is not an RFC 3339 instant with an offset")
    provenance = document.get("provenance") if isinstance(document.get("provenance"), dict) else None
    if provenance is None:
        problems.append("provenance is absent or not an object")
    else:
        missing = {"clock_source", "uncertainty_seconds"} - set(provenance)
        if missing:
            problems.append(f"provenance omits {sorted(missing)}")
        extra = set(provenance) - PROVENANCE_MEMBERS
        if extra:
            problems.append(f"provenance carries unknown members {sorted(extra)}")
        clock = provenance.get("clock_source")
        if clock not in CLOCK_SOURCES:
            problems.append(f"provenance.clock_source {clock!r} is not one of {list(CLOCK_SOURCES)}")
        seconds = provenance.get("uncertainty_seconds")
        if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
            problems.append("provenance.uncertainty_seconds must be a non-negative integer")
        if clock == "timestamp-authority" and not _meaningful(provenance.get("proof_digest")):
            problems.append(
                "provenance.clock_source is timestamp-authority and no proof_digest names the token "
                "the timestamp rests on"
            )
    signature = document.get("signature")
    if not isinstance(signature, dict):
        problems.append("signature is absent: an unsigned timestamp is not evidence")
    else:
        extra = set(signature) - SIGNATURE_MEMBERS
        if extra:
            problems.append(f"signature carries unknown members {sorted(extra)}")
        if signature.get("alg") != ALG:
            problems.append(f"signature.alg is {signature.get('alg')!r}, expected {ALG!r}")
        if not _meaningful(signature.get("value")):
            problems.append("signature.value is absent")
    return problems


def _reference_problems(document: dict, status_record: dict | None, revocation: dict | None) -> list[str]:
    """Whether the record names the revocation the caller is holding."""
    if status_record is None:
        return []
    problems: list[str] = []
    named = document.get("revocation") if isinstance(document.get("revocation"), dict) else {}
    expected = statement_digest(status_record)
    if named.get("status_record_digest") != expected:
        problems.append(
            f"revocation.status_record_digest is {named.get('status_record_digest')!r}, but the "
            f"status statement in hand hashes to {expected!r}"
        )
    claimed = named.get("revoked_at")
    authoritative = status_record.get("revoked_at")
    if claimed != authoritative:
        problems.append(
            f"revocation.revoked_at is {claimed!r} and the status statement records {authoritative!r}: "
            "the record describes a different withdrawal than the one in hand"
        )
    named_authorization = named.get("authorization_id")
    authoritative_id = status_record.get("authorization_id")
    if named_authorization != authoritative_id:
        problems.append(
            f"revocation.authorization_id is {named_authorization!r} and the status statement names "
            f"{authoritative_id!r}"
        )
    if revocation is not None:
        if _meaningful(revocation.get("status_source")) and named.get("status_source") != revocation.get(
            "status_source"
        ):
            problems.append(
                f"revocation.status_source is {named.get('status_source')!r}, and the answer in hand "
                f"came from {revocation.get('status_source')!r}"
            )
    return problems


def load(
    documents,
    verify,
    keys: dict[str, bytes] | None = None,
    *,
    public_key: bytes | None = None,
    expected_verifier_id: str | None = None,
    status_record: dict | None = None,
    revocation: dict | None = None,
    source: str | None = None,
    require_reference: bool = False,
) -> Application:
    """Check one or more records against the status statement they name.

    Never raises on a bad record. A record that is unsigned, edited after
    signing, signed by a key the caller does not hold, applied by another
    verifier, or that names another revocation leaves the answer
    `order_indeterminate` with the reason recorded -- never a time.
    """
    if isinstance(documents, dict):
        documents = [documents]
    application = Application(source=source)
    if require_reference and documents and status_record is None:
        # A record that names no statement this verifier holds cannot be tied to
        # the revocation under examination, so its time orders nothing.
        application.documents.extend(documents)
        application.problems.append(
            "the record cannot be bound to a status statement: none was supplied with the receipt, "
            "so which revocation it applied is not established"
        )
        application.why = "; ".join(application.problems)
        return application
    authentic: list[dict] = []
    for document in documents or []:
        application.documents.append(document if isinstance(document, dict) else {})
        problems = _structure_problems(document)
        if problems:
            application.problems.extend(problems)
            continue
        signature = document["signature"]
        if keys and public_key is None:
            public_key = keys.get(signature.get("key_id"))
        if public_key is None:
            application.problems.append(
                f"no key was supplied for the signer {signature.get('key_id')!r}, so the record's "
                "time is not authenticated"
            )
            continue
        if signature.get("key_id") != key_id(public_key):
            application.problems.append(
                f"signature.key_id is {signature.get('key_id')!r} and the supplied key is "
                f"{key_id(public_key)!r}: the record names a key that is not the one presented"
            )
            continue
        value = signature.get("value") or ""
        try:
            bytes.fromhex(value)
        except ValueError:
            application.problems.append("signature.value is not hex")
            continue
        # The caller's verifier takes the signature as hex, the same shape the
        # receipt check uses.
        if not verify(signature.get("alg"), public_key, value, body(document)):
            application.problems.append("signature does not verify over the record body")
            continue
        verifier_id = document["verifier"]["id"]
        if expected_verifier_id is not None and verifier_id != expected_verifier_id:
            application.problems.append(
                f"the record was applied by {verifier_id!r} and this receiver is "
                f"{expected_verifier_id!r}: another verifier's application is not this one's"
            )
            continue
        problems = _reference_problems(document, status_record, revocation)
        if problems:
            application.problems.extend(problems)
            continue
        authentic.append(document)

    if not authentic:
        application.verified = False
        if application.problems:
            application.why = "; ".join(application.problems)
        else:
            application.why = "no record was supplied"
        return application

    times = []
    for document in authentic:
        moment = _parse_instant(document["applied_at"])
        if moment not in times:
            times.append(moment)
    first = authentic[0]
    application.verified = True
    application.verifier_id = first["verifier"]["id"]
    application.clock_source = first["provenance"]["clock_source"]
    application.proof_digest = first["provenance"].get("proof_digest")
    application.uncertainty = timedelta(seconds=max(
        int(document["provenance"]["uncertainty_seconds"]) for document in authentic
    ))
    application.times = times
    application.applied_at = times[0]
    if len(times) > 1:
        application.why = "two authentic records disagree about when the revocation was applied"
    else:
        application.why = (
            f"signature verifies under {key_id(public_key) if public_key else first['signature']['key_id']}"
        )
        if len(authentic) > 1:
            application.why += f"; {len(authentic)} identical copies, applied once"
    return application


def load_paths(
    paths,
    verify,
    keys: dict[str, bytes] | None = None,
    **kwargs,
) -> Application:
    """Read records from files. A file that cannot be parsed is a problem, not an exception."""
    documents: list[dict] = []
    unreadable: list[str] = []
    for path in paths or ():
        try:
            documents.append(json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            unreadable.append(f"{path}: {exc}")
    application = load(documents, verify, keys, **kwargs)
    if unreadable:
        application.documents.extend({} for _ in unreadable)
        application.problems.extend(f"could not read {item}" for item in unreadable)
        if application.verified:
            # A record that could not be read might be the one that orders the
            # revocation. Silence about it would claim more than is known.
            application.verified = False
            application.why = "; ".join(application.problems)
    return application


# --- the one place the ordering rule is written down -----------------------

ESTABLISHED = "established"
CONTRADICTED = "contradicted"
NOT_ESTABLISHED = "not_established"

# Words used in the basis text, so a reader can tell which of the three
# questions an answer belongs to without reading this module.
REASON_MISSING = "revocation_application_missing"
REASON_UNRELIABLE = "revocation_application_unreliable"
REASON_CONFLICTING = "revocation_application_conflicting"
REASON_INDETERMINATE = "revocation_application_order_indeterminate"


def conclude(
    revoked_at: datetime | None,
    instant: datetime | None,
    application: Application | None,
    basis_source: str,
) -> tuple[str, str, list[str], str | None, str]:
    """The dimension state for "was the grant live at `instant`".

    Returns `(state, basis, evidence, undecidable_reason, order)`. The authority's
    `revoked_at` is quoted in the basis and never used to order events by itself:
    the order comes from `application`, which is this verifier's own authenticated
    record. `instant=None` means the caller could not resolve one, which the
    dimension reports as a gap before it reaches this function.
    """
    if revoked_at is None:
        return (
            ESTABLISHED,
            f"no revocation is recorded in {basis_source}",
            [f"instant={_fmt(instant)}"] if instant else [],
            None,
            ORDER_ABSENT,
        )
    if instant is not None and revoked_at > instant:
        # The authority's own record places the withdrawal after the instant, so
        # the grant was live when it was read. No ordering question arises: this
        # verifier cannot have applied a revocation that had not happened.
        return (
            ESTABLISHED,
            f"the withdrawal recorded in {basis_source} at {_fmt(revoked_at)} follows the instant "
            f"{_fmt(instant)}: the grant was live when it was read",
            [f"revoked_at={_fmt(revoked_at)}", f"instant={_fmt(instant)}"],
            None,
            ORDER_ABSENT if application is None else application.order_at(instant)[0],
        )
    order, order_basis = (
        application.order_at(instant)
        if application is not None
        else (
            ORDER_ABSENT,
            "no revocation-application record was supplied, so when this verifier applied the "
            "revocation is not established",
        )
    )
    evidence = [
        f"revoked_at={_fmt(revoked_at)}",
        f"instant={_fmt(instant)}",
        f"revocation_application={order}",
    ]
    if order == APPLIED_BEFORE:
        return (
            CONTRADICTED,
            f"{order_basis}; the authority records the withdrawal at {_fmt(revoked_at)} in "
            f"{basis_source}",
            evidence,
            None,
            order,
        )
    if order == APPLIED_AFTER:
        return (
            ESTABLISHED,
            f"{order_basis}; the authority records the withdrawal at {_fmt(revoked_at)} in "
            f"{basis_source}, which follows the instant and does not retract the answer given for it",
            evidence,
            None,
            order,
        )
    claim = (
        f"the authority records a withdrawal at {_fmt(revoked_at)} in {basis_source}, at or before "
        f"the instant {_fmt(instant)}" if instant is not None and revoked_at <= instant else
        f"the authority records a withdrawal at {_fmt(revoked_at)} in {basis_source}"
    )
    reason = {
        ORDER_ABSENT: REASON_MISSING,
        ORDER_INDETERMINATE: REASON_INDETERMINATE,
        ORDER_CONFLICTING: REASON_CONFLICTING,
    }.get(order, REASON_UNRELIABLE)
    return (
        NOT_ESTABLISHED,
        f"{claim}, and {order_basis}: whether this verifier had applied it when it answered is "
        "not established",
        evidence,
        reason,
        order,
    )
