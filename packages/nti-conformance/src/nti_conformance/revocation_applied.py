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

from . import ordering
from .canonical import canonical_bytes

SCHEMA = "nti.revocation.application/1"
# /2 drops the authority's `revoked_at` from the record and adds the committed
# position the verifier's log gave the application. The time stays as the
# verifier's own authenticated statement; the position is what a consensus-backed
# deployment orders by.
SCHEMA_V2 = "nti.revocation.application/2"
# /3 adds the two facts a duration needs and /2 cannot supply: which receipt the
# application acted on, and which clock domain both readings came from. Without
# them "how long did the verifier hold it" is a subtraction of two numbers with
# no relationship to each other.
SCHEMA_V3 = "nti.revocation.application/3"
SCHEMAS = (SCHEMA, SCHEMA_V2, SCHEMA_V3)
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
TOP_MEMBERS_V2 = TOP_MEMBERS | {"event"}
VERIFIER_MEMBERS = frozenset({"id"})
VERIFIER_MEMBERS_V2 = frozenset({"id", "logical_id"})
REVOCATION_MEMBERS = frozenset(
    {"status_source", "status_record_digest", "authorization_id", "revoked_at", "reason_code"}
)
# /2 carries no authority timestamp at all: the record says which authority
# statement it applied (by digest and source), not when the authority claims the
# grant ended.
REVOCATION_MEMBERS_V2 = frozenset(
    {"status_source", "status_record_digest", "authorization_id", "reason_code"}
)
EVENT_MEMBERS = frozenset({"id", "logical_id", "epoch", "sequence"})
PROVENANCE_MEMBERS = frozenset({"clock_source", "uncertainty_seconds", "proof_digest"})
SIGNATURE_MEMBERS = frozenset({"alg", "key_id", "value"})

# /3: which receipt this application acted on, and which clock domain both
# readings came from. `digest` is over the receipt document, so the pair cannot
# be assembled from two different revocations.
RECEIVED_MEMBERS = frozenset({"digest", "event_id"})
# What makes two readings comparable. `domain_id` names one clock domain -- a
# host and a boot session, an HSM, or a timestamp authority -- and two readings
# from different domains are never subtracted, because nothing establishes that
# their seconds are the same seconds.
CLOCK_MEMBERS = frozenset({"domain_id", "source", "resolution_ms", "uncertainty_ms"})
TOP_MEMBERS_V3 = TOP_MEMBERS_V2 | {"received", "clock"}

# The clock domains a /3 record may name. `monotonic` is a counter that cannot
# step backwards inside one domain; `hsm-counter` is the same idea inside a
# device; `timestamp-authority` is a third party's reading. All three are usable
# for a duration only when both readings name the same domain.
CLOCK_DOMAIN_SOURCES = ("monotonic", "hsm-counter", "timestamp-authority")


def _is_digest(value) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    body = value[len("sha256:"):]
    return len(body) == 64 and all(character in "0123456789abcdef" for character in body)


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


def build_v2(
    verifier_id: str,
    logical_verifier_id: str,
    applied_at: str,
    *,
    status_source: str,
    status_record: dict,
    event_id: str,
    epoch: int,
    sequence: int,
    reason_code: str | None = None,
    authorization_id: str | None = None,
    clock_source: str = "verifier-clock",
    uncertainty_seconds: int = 0,
    proof_digest: str | None = None,
) -> dict:
    """The unsigned /2 record: same facts, no authority timestamp, plus a position.

    The position here is a *claim* by the verifier. It becomes evidence only when
    a `nti.verifier.commit/1` proof for the same event verifies against the
    receiver's membership (`Application.attach_commit`).
    """
    revocation = {
        "status_source": status_source,
        "status_record_digest": statement_digest(status_record),
        "reason_code": reason_code if reason_code is not None else status_record.get("reason_code"),
        "authorization_id": (
            authorization_id if authorization_id is not None else status_record.get("authorization_id")
        ),
    }
    provenance: dict = {"clock_source": clock_source, "uncertainty_seconds": uncertainty_seconds}
    if proof_digest is not None:
        provenance["proof_digest"] = proof_digest
    return {
        "schema": SCHEMA_V2,
        "verifier": {"id": verifier_id, "logical_id": logical_verifier_id},
        "applied_at": applied_at,
        "revocation": revocation,
        "event": {"id": event_id, "logical_id": logical_verifier_id, "epoch": epoch, "sequence": sequence},
        "provenance": provenance,
    }


def build_v3(
    verifier_id: str,
    logical_verifier_id: str,
    applied_at: str,
    *,
    status_source: str,
    status_record: dict,
    event_id: str,
    epoch: int,
    sequence: int,
    receipt_digest: str,
    receipt_event_id: str,
    clock_domain_id: str,
    clock_source: str = "monotonic",
    clock_resolution_ms: int = 1,
    clock_uncertainty_ms: int = 0,
    reason_code: str | None = None,
    authorization_id: str | None = None,
    proof_digest: str | None = None,
) -> dict:
    """The unsigned /3 record: /2 plus the receipt it acted on and its clock domain.

    The receipt digest is what stops an application being paired with a receipt
    for a different withdrawal. The clock block is what stops two times being
    subtracted when nothing says they are on the same clock.
    """
    record = build_v2(
        verifier_id,
        logical_verifier_id,
        applied_at,
        status_source=status_source,
        status_record=status_record,
        event_id=event_id,
        epoch=epoch,
        sequence=sequence,
        reason_code=reason_code,
        authorization_id=authorization_id,
        clock_source="verifier-clock",
        uncertainty_seconds=max(0, clock_uncertainty_ms // 1000),
        proof_digest=proof_digest,
    )
    record["schema"] = SCHEMA_V3
    record["received"] = {"digest": receipt_digest, "event_id": receipt_event_id}
    record["clock"] = {
        "domain_id": clock_domain_id,
        "source": clock_source,
        "resolution_ms": clock_resolution_ms,
        "uncertainty_ms": clock_uncertainty_ms,
    }
    return record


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
    schema: str | None = None
    logical_verifier_id: str | None = None
    event_id: str | None = None
    epoch: int | None = None
    sequence: int | None = None
    # The commit proof for this application, once a caller supplies one, and
    # whether it lines up with the record it is supposed to prove.
    commit: dict | None = None
    commit_ok: bool | None = None
    commit_why: str = ""
    # /3 only: the receipt this application acted on and the clock domain both
    # readings came from. Empty on /1 and /2, where no duration is computable.
    received: dict | None = None
    clock: dict | None = None
    # The one authentic document the fields above were read from. `documents`
    # also holds the copies that were refused, so it is not a substitute.
    document: dict | None = None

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
            "schema": self.schema,
            "logical_verifier_id": self.logical_verifier_id,
            "event_id": self.event_id,
            "position": (
                None if self.sequence is None else {"epoch": self.epoch, "sequence": self.sequence}
            ),
            "commit_verified": self.commit_ok,
            "commit_basis": self.commit_why or None,
            "received": self.received,
            "clock": self.clock,
        }

    def strict_order_at(self, instant: datetime | None) -> str | None:
        """The order this record's own clock states *without* a tie.

        `order_at` treats "applied at the instant" as applied before it, which is
        the right conservative answer for the /1 rule and the wrong input for
        conflict detection: an application stamped exactly at the instant is
        ambiguous, not contradictory. Only a gap between the uncertainty window
        and the instant is a statement strong enough to contradict a position.
        """
        if not self.verified or self.applied_at is None or instant is None:
            return None
        applied, window = self.applied_at, self.uncertainty
        if applied + window < instant:
            return APPLIED_BEFORE
        if applied - window > instant:
            return APPLIED_AFTER
        return None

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

    def attach_commit(self, commit, membership, verify, *, keys=None) -> None:
        """Bind a `nti.verifier.commit/1` proof to this record and check the binding.

        The record *claims* a position; only this call turns the claim into
        evidence. Every field that ties the proof to this application is checked,
        and any mismatch leaves `commit_ok` false with the reason kept for the
        report. A proof for another event, another revocation, another verifier,
        another position, or another record digest is not this record's proof.
        """
        self.commit = commit
        self.commit_ok = False
        if not self.verified:
            self.commit_why = "the record it is supposed to prove did not verify"
            return
        if membership is None:
            self.commit_why = "no membership was supplied, so no replica set can be held to the position"
            return
        checked = ordering.check_commit(commit, membership, verify, keys=keys)
        if not checked.ok:
            self.commit_why = checked.why()
            return
        entry = commit["entry"]
        problems: list[str] = []
        if entry.get("kind") != ordering.KIND_REVOCATION_APPLIED:
            problems.append(
                f"the committed event is {entry.get('kind')!r}, not "
                f"{ordering.KIND_REVOCATION_APPLIED!r}"
            )
        if self.logical_verifier_id is not None and entry.get("logical_verifier_id") != self.logical_verifier_id:
            problems.append("the committed event belongs to another logical verifier")
        if self.event_id is not None and entry.get("event_id") != self.event_id:
            problems.append(
                f"the committed event is {entry.get('event_id')!r} and the record names {self.event_id!r}"
            )
        if self.sequence is not None and (
            entry.get("sequence") != self.sequence or entry.get("epoch") != self.epoch
        ):
            problems.append(
                f"the commit places the event at epoch {entry.get('epoch')} sequence "
                f"{entry.get('sequence')} and the record claims epoch {self.epoch} sequence {self.sequence}"
            )
        if self.documents:
            record_digest = "sha256:" + hashlib.sha256(canonical_bytes(self.documents[0])).hexdigest()
            if entry.get("record_digest") != record_digest:
                problems.append(
                    f"the committed record digest is {entry.get('record_digest')!r} and this signed "
                    f"record hashes to {record_digest!r}"
                )
            named = (self.documents[0].get("revocation") or {}).get("status_record_digest")
            if named is not None and entry.get("subject_digest") != named:
                problems.append(
                    f"the committed subject is {entry.get('subject_digest')!r} and the record applied "
                    f"the status statement {named!r}"
                )
        if problems:
            self.commit_why = "; ".join(problems)
            return
        self.commit_ok = True
        self.commit_why = (
            f"committed at epoch {entry['epoch']} sequence {entry['sequence']} by "
            f"{len(checked.signers)} of {membership.total} replicas "
            f"({', '.join(checked.signers)})"
        )


def _structure_problems(document: dict) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["the record is not an object"]
    schema = document.get("schema")
    if schema not in SCHEMAS:
        problems.append(f"schema is {schema!r}, expected one of {list(SCHEMAS)}")
    # /1 keeps the authority's timestamp, /2 and /3 drop it, /3 adds the receipt
    # binding and the clock domain. One integer keeps the three apart without a
    # chain of booleans.
    version = {SCHEMA: 1, SCHEMA_V2: 2, SCHEMA_V3: 3}.get(schema, 1)
    v2 = version >= 2
    v3 = version >= 3
    unknown = set(document) - (TOP_MEMBERS_V3 if v3 else TOP_MEMBERS_V2 if v2 else TOP_MEMBERS)
    if unknown:
        problems.append(f"unknown members {sorted(unknown)}")
    verifier = document.get("verifier") if isinstance(document.get("verifier"), dict) else None
    if verifier is None:
        problems.append("verifier is absent or not an object")
    else:
        extra = set(verifier) - (VERIFIER_MEMBERS_V2 if v2 else VERIFIER_MEMBERS)
        if extra:
            problems.append(f"verifier carries unknown members {sorted(extra)}")
        if not _meaningful(verifier.get("id")):
            problems.append("verifier.id is absent")
        if v2 and not _meaningful(verifier.get("logical_id")):
            problems.append("verifier.logical_id is absent: a committed position belongs to a logical verifier")
    if _parse_instant(document.get("applied_at")) is None:
        problems.append("applied_at is absent, or is not an RFC 3339 instant with an offset")
    revocation = document.get("revocation") if isinstance(document.get("revocation"), dict) else None
    if revocation is None:
        problems.append("revocation is absent or not an object")
    else:
        required = {"status_source", "status_record_digest", "authorization_id"}
        if not v2:
            required = required | {"revoked_at"}
        missing = required - set(revocation)
        if missing:
            problems.append(f"revocation omits {sorted(missing)}")
        extra = set(revocation) - (REVOCATION_MEMBERS_V2 if v2 else REVOCATION_MEMBERS)
        if extra:
            problems.append(f"revocation carries unknown members {sorted(extra)}")
        if not v2:
            revoked_at = revocation.get("revoked_at")
            if revoked_at is not None and _parse_instant(revoked_at) is None:
                problems.append("revocation.revoked_at is not an RFC 3339 instant with an offset")
    if v2:
        event = document.get("event") if isinstance(document.get("event"), dict) else None
        if event is None:
            problems.append("event is absent or not an object")
        else:
            missing = {"id", "logical_id", "epoch", "sequence"} - set(event)
            if missing:
                problems.append(f"event omits {sorted(missing)}")
            extra = set(event) - EVENT_MEMBERS
            if extra:
                problems.append(f"event carries unknown members {sorted(extra)}")
            if not _meaningful(event.get("id")):
                problems.append("event.id is absent")
            if not _meaningful(event.get("logical_id")):
                problems.append("event.logical_id is absent")
            epoch, sequence = event.get("epoch"), event.get("sequence")
            if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
                problems.append("event.epoch must be a positive integer")
            if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
                problems.append("event.sequence must be a positive integer")
    if v3:
        received = document.get("received") if isinstance(document.get("received"), dict) else None
        if received is None:
            problems.append("received is absent: an application that names no receipt has no duration")
        else:
            missing = {"digest", "event_id"} - set(received)
            if missing:
                problems.append(f"received omits {sorted(missing)}")
            extra = set(received) - RECEIVED_MEMBERS
            if extra:
                problems.append(f"received carries unknown members {sorted(extra)}")
            if not _is_digest(received.get("digest")):
                problems.append("received.digest is not a sha256 digest of the receipt")
            if not _meaningful(received.get("event_id")):
                problems.append("received.event_id is absent")
        clock_block = document.get("clock") if isinstance(document.get("clock"), dict) else None
        if clock_block is None:
            problems.append("clock is absent: two times with no named clock domain are not a duration")
        else:
            missing = {"domain_id", "source", "resolution_ms", "uncertainty_ms"} - set(clock_block)
            if missing:
                problems.append(f"clock omits {sorted(missing)}")
            extra = set(clock_block) - CLOCK_MEMBERS
            if extra:
                problems.append(f"clock carries unknown members {sorted(extra)}")
            if not _meaningful(clock_block.get("domain_id")):
                problems.append("clock.domain_id is absent: a reading must name the clock it came from")
            if clock_block.get("source") not in CLOCK_DOMAIN_SOURCES:
                problems.append(
                    f"clock.source {clock_block.get('source')!r} is not one of {list(CLOCK_DOMAIN_SOURCES)}"
                )
            for member in ("resolution_ms", "uncertainty_ms"):
                value = clock_block.get(member)
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    problems.append(f"clock.{member} must be a non-negative integer")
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


def _cross_reference_problems(document: dict) -> list[str]:
    """Whether the record's own two identifiers agree with each other."""
    problems: list[str] = []
    verifier = document.get("verifier") if isinstance(document.get("verifier"), dict) else {}
    event = document.get("event") if isinstance(document.get("event"), dict) else None
    if event is not None:
        if event.get("logical_id") != verifier.get("logical_id"):
            problems.append(
                f"event.logical_id is {event.get('logical_id')!r} and verifier.logical_id is "
                f"{verifier.get('logical_id')!r}: the position would belong to another verifier"
            )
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
    # /2 and /3 both drop the authority's timestamp on purpose: the record says
    # which statement it applied, not when the authority says the grant ended.
    if document.get("schema") not in (SCHEMA_V2, SCHEMA_V3):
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
        problems = _cross_reference_problems(document)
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
    positions: list[tuple[int, int]] = []
    for document in authentic:
        moment = _parse_instant(document["applied_at"])
        if moment not in times:
            times.append(moment)
        event = document.get("event") if isinstance(document.get("event"), dict) else None
        if event is not None:
            position = (event["epoch"], event["sequence"])
            if position not in positions:
                positions.append(position)
    first = authentic[0]
    if len(positions) > 1:
        application.problems.append(
            "two authentic records name different committed positions ("
            + ", ".join(f"epoch {epoch} sequence {sequence}" for epoch, sequence in positions)
            + "), so which one the log committed is not established"
        )
        application.why = "; ".join(application.problems)
        return application
    application.verified = True
    application.verifier_id = first["verifier"]["id"]
    application.clock_source = first["provenance"]["clock_source"]
    application.proof_digest = first["provenance"].get("proof_digest")
    application.uncertainty = timedelta(seconds=max(
        int(document["provenance"]["uncertainty_seconds"]) for document in authentic
    ))
    application.times = times
    application.applied_at = times[0]
    application.schema = first.get("schema")
    application.document = first
    application.received = (
        dict(first["received"]) if isinstance(first.get("received"), dict) else None
    )
    application.clock = dict(first["clock"]) if isinstance(first.get("clock"), dict) else None
    if positions:
        event = first["event"]
        application.logical_verifier_id = event["logical_id"]
        application.event_id = event["id"]
        application.epoch, application.sequence = positions[0]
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
# A committed position was expected and is not there, or does not verify. These
# are the fail-closed answers of the consensus-backed model: they never become a
# verdict about the authorization itself.
REASON_COMMIT_MISSING = "verifier_commit_missing"
REASON_COMMIT_INVALID = "verifier_commit_invalid"
REASON_MEMBERSHIP_MISSING = "verifier_membership_missing"
REASON_CONFLICTING_POSITION = "verifier_position_conflicting"
REASON_TIME_POSITION_CONFLICT = "verifier_time_and_position_disagree"
REASON_REQUIRE_POSITION = "verifier_position_required"


def bind_decision(commit, receipt: dict, membership, verify, *, keys=None):
    """Check that a decision commit is *this* receipt's decision, then return it.

    A position in a log is only about the decision if the log committed that
    decision. The binding is the receipt's digest: the committed event must be an
    `authorization.decision` whose `record_digest` is the digest of the receipt
    being evaluated. Anything else is a proof about another decision, and a proof
    about another decision orders nothing here.
    """
    if commit is None:
        return None, None
    if membership is None or verify is None:
        return None, (
            "a decision commit was supplied and no verifier membership was given, so it cannot be "
            "attributed to a replica set"
        )
    checked = ordering.check_commit(commit, membership, verify, keys=keys)
    if not checked.ok:
        return None, f"the decision commit does not verify: {checked.why()}"
    entry = commit["entry"]
    if entry.get("kind") != ordering.KIND_AUTHORIZATION_DECISION:
        return None, (
            f"the committed event is {entry.get('kind')!r}, not "
            f"{ordering.KIND_AUTHORIZATION_DECISION!r}"
        )
    digest = "sha256:" + hashlib.sha256(canonical_bytes(receipt)).hexdigest()
    if entry.get("record_digest") != digest:
        return None, (
            f"the committed decision is {entry.get('record_digest')!r} and this receipt hashes to "
            f"{digest!r}: the position belongs to another decision"
        )
    return commit, None


def conclude(
    revoked_at: datetime | None,
    instant: datetime | None,
    application: Application | None,
    basis_source: str,
    *,
    decision_commit=None,
    decision_problem: str | None = None,
    membership=None,
    verify=None,
    keys: dict[str, bytes] | None = None,
    checkpoint=None,
    require_position: bool = False,
) -> tuple[str, str, list[str], str | None, str]:
    """The dimension state for "was the grant live at `instant`".

    Returns `(state, basis, evidence, undecidable_reason, order)`.

    Two orderings are possible and they are not interchangeable:

    * **position** -- the application and the decision were both committed to one
      logical verifier's log, and the log says which came first. This is what a
      deployment with replicas orders by. It is checked first, and when a caller
      asks for it (`require_position`) or supplies any part of it, its absence or
      failure is the answer: the function does not quietly drop to a weaker
      question.
    * **time** -- the verifier's own signed `applied_at`, compared with the
      instant the decision answers for, within the uncertainty the verifier
      declared. This is the /1 model and it survives for evidence that predates
      positions.

    What is *not* here, and used to be: comparing the authority's `revoked_at`
    with the instant to conclude that the grant was live because the authority's
    claim came later. That compared two other parties' statements and called the
    result a fact about this verifier. It is gone; a revocation with no verifier
    ordering evidence is `not_established`, whoever's clock says what.
    """
    if revoked_at is None:
        return (
            ESTABLISHED,
            f"no revocation is recorded in {basis_source}",
            [f"instant={_fmt(instant)}"] if instant else [],
            None,
            ORDER_ABSENT,
        )

    wants_position = (
        decision_commit is not None
        or decision_problem is not None
        or (application is not None and application.commit is not None)
    )
    if wants_position or require_position:
        return _conclude_by_position(
            revoked_at,
            instant,
            application,
            basis_source,
            decision_commit=decision_commit,
            decision_problem=decision_problem,
            membership=membership,
            verify=verify,
            keys=keys,
            checkpoint=checkpoint,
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
    evidence = [f"instant={_fmt(instant)}", f"revocation_application={order}"]
    if order == APPLIED_BEFORE:
        return (
            CONTRADICTED,
            f"{order_basis}; the grant the decision relied on was one this verifier had already "
            "withdrawn by the instant it answered for",
            evidence,
            None,
            order,
        )
    if order == APPLIED_AFTER:
        return (
            ESTABLISHED,
            f"{order_basis}; the withdrawal happened after the instant the decision answers for and "
            "does not retract that answer",
            evidence,
            None,
            order,
        )
    reason = {
        ORDER_ABSENT: REASON_MISSING,
        ORDER_INDETERMINATE: REASON_INDETERMINATE,
        ORDER_CONFLICTING: REASON_CONFLICTING,
    }.get(order, REASON_UNRELIABLE)
    return (
        NOT_ESTABLISHED,
        f"the authority records a withdrawal in {basis_source}, and {order_basis}: whether this "
        "verifier had applied it when it answered is not established",
        evidence,
        reason,
        order,
    )


def _conclude_by_position(
    revoked_at: datetime | None,
    instant: datetime | None,
    application: Application | None,
    basis_source: str,
    *,
    decision_commit,
    decision_problem,
    membership,
    verify,
    keys,
    checkpoint,
) -> tuple[str, str, list[str], str | None, str]:
    evidence = [f"revoked_at_claim={_fmt(revoked_at)}", f"instant={_fmt(instant)}"]
    if decision_problem is not None:
        return (
            NOT_ESTABLISHED,
            decision_problem,
            evidence,
            REASON_COMMIT_INVALID,
            ORDER_INDETERMINATE,
        )
    if application is None or not application.verified:
        return (
            NOT_ESTABLISHED,
            "a committed position was required for this revocation and no usable application "
            "record was supplied: "
            + (application.why if application is not None and application.why else "none was supplied"),
            evidence + ["revocation_application=absent"],
            REASON_COMMIT_MISSING,
            ORDER_INDETERMINATE,
        )
    if application.commit is None:
        if application.epoch is None or application.sequence is None:
            return (
                NOT_ESTABLISHED,
                "the record carries no committed position, and this receiver requires one: a "
                "deployment with replicas does not fall back to the record's own clock",
                evidence + ["revocation_application=no_position"],
                REASON_COMMIT_MISSING,
                ORDER_INDETERMINATE,
            )
        return (
            NOT_ESTABLISHED,
            f"the receiver's record claims epoch {application.epoch} sequence {application.sequence} "
            "and no commit proof was supplied for it, so the claim is unbacked",
            evidence + [f"revocation_application_claim=epoch{application.epoch}/seq{application.sequence}"],
            REASON_COMMIT_MISSING,
            ORDER_INDETERMINATE,
        )
    if decision_commit is None:
        return (
            NOT_ESTABLISHED,
            "the revocation application has a committed position and the decision has none, so the "
            "two cannot be ordered against each other",
            evidence,
            REASON_COMMIT_MISSING,
            ORDER_INDETERMINATE,
        )
    if membership is None or verify is None:
        return (
            NOT_ESTABLISHED,
            "no verifier membership was supplied, so neither commit can be attributed to a replica set",
            evidence,
            REASON_MEMBERSHIP_MISSING,
            ORDER_INDETERMINATE,
        )
    if not application.commit_ok:
        return (
            NOT_ESTABLISHED,
            "the commit proof supplied for the revocation application does not verify: "
            + (application.commit_why or "it did not verify"),
            evidence,
            REASON_COMMIT_INVALID,
            ORDER_INDETERMINATE,
        )

    result = ordering.order(
        application.commit, decision_commit, membership, verify, keys=keys, checkpoint=checkpoint
    )
    evidence = evidence + list(result.evidence) + [f"position_order={result.state}"]
    if result.reason:
        evidence.append(f"position_reason={result.reason}")

    # The record's own clock is a second, weaker statement about the same two
    # events. When both exist and they disagree, one of them is wrong and this
    # function will not pick: the answer is that the order is not established.
    if result.decided:
        positional_word = (
            APPLIED_BEFORE if result.state == ordering.ORDER_BEFORE else APPLIED_AFTER
        )
        strict = application.strict_order_at(instant)
        if strict is not None and strict != positional_word:
            return (
                NOT_ESTABLISHED,
                f"the record's own clock places the application {strict.replace('_instant', '')} the "
                f"instant, and the log's committed position ({result.basis}) says otherwise; neither "
                "is discarded here",
                evidence + [f"record_time_order={strict}", f"position_order={result.state}"],
                REASON_TIME_POSITION_CONFLICT,
                ORDER_CONFLICTING,
            )

    if result.state == ordering.ORDER_BEFORE:
        return (
            CONTRADICTED,
            f"{result.basis}; the grant the decision relied on had already been withdrawn in this "
            "verifier's committed history when the decision was committed",
            evidence,
            None,
            APPLIED_BEFORE,
        )
    if result.state == ordering.ORDER_AFTER:
        return (
            ESTABLISHED,
            f"{result.basis}; the withdrawal was committed after the decision and does not retract "
            "the answer given for that instant",
            evidence,
            None,
            APPLIED_AFTER,
        )
    if result.state == ordering.ORDER_CONFLICTING:
        return (
            NOT_ESTABLISHED,
            result.basis,
            evidence,
            REASON_CONFLICTING_POSITION,
            ORDER_CONFLICTING,
        )
    reason_map = {
        ordering.REASON_CROSS_EPOCH: REASON_INDETERMINATE,
        ordering.REASON_WRONG_VERIFIER: REASON_INDETERMINATE,
        ordering.REASON_SAME_EVENT: REASON_INDETERMINATE,
        ordering.REASON_QUORUM: REASON_COMMIT_INVALID,
        ordering.REASON_MISSING: REASON_COMMIT_MISSING,
        ordering.REASON_CHECKPOINT: REASON_COMMIT_INVALID,
        ordering.REASON_ANCHOR: REASON_COMMIT_INVALID,
    }
    return (
        NOT_ESTABLISHED,
        result.basis,
        evidence,
        reason_map.get(result.reason, REASON_COMMIT_INVALID),
        ORDER_INDETERMINATE,
    )
