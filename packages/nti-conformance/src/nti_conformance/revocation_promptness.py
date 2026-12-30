"""How long a verifier held a revocation before it acted on it.

Two different questions live next to each other and must not be merged:

    order       did the verifier apply the revocation before or after it made
                a particular decision?
    promptness  how long did the verifier hold a revocation it had accepted,
                measured against the maximum delay its profile allows?

The first is settled by committed positions (`ordering`, `revocation_applied`).
The second cannot be: a position says which event came first, never how many
seconds lay between them. A log with no clocks orders events perfectly and
measures no duration at all.

The evidence for a duration is a pair of signed records from one logical
verifier:

    nti.revocation.receipt/1      the verifier accepted a valid revocation for
                                  processing, at `received_at`, on a named clock
    nti.revocation.application/3  the verifier applied it, at `applied_at`, on a
                                  named clock, citing the receipt it acted on

Both are committed to the verifier's log, so a receiver can check that the
verifier committed receipt before application. That is the ordering half. The
duration half rests on the clock model below, and on nothing else.

Clock model, stated so it can be argued with:

* A reading is only a number. `clock.domain_id` names the clock the number came
  from: a host and a boot session, an HSM, a timestamp authority. Two readings
  from different domains are never subtracted. Nothing here establishes that two
  machines' seconds are the same seconds, and this module does not assume it.
* Inside one domain, `monotonic` and `hsm-counter` are counters that do not step
  backwards for the life of the domain. A process restart inside the same boot
  keeps the domain; a reboot ends it, so a receipt from before a restart and an
  application after it are in different domains and the duration is
  `not_established` rather than guessed from a wall clock that was reset.
* Receipt on one replica and application on another are different domains for
  the same reason. A deployment that wants a promptness answer for failover has
  to give both replicas one shared clock domain -- an HSM counter or a timestamp
  authority both qualify -- and this module will then use it. It will not invent
  comparability the records do not claim.
* `resolution_ms` and `uncertainty_ms` bound the error of each reading. The
  interval between the two readings is `[delta - u, delta + u]` with `u` the sum
  of both records' uncertainty and resolution. When that interval straddles the
  profile's maximum delay, the bound was neither met nor missed, and the answer
  is `not_established`.

What this module establishes, given authentic records, a shared clock domain and
committed order:

* that the verifier held this revocation for an interval whose bounds are known;
* therefore, when the interval lies wholly inside or wholly outside the
  profile's maximum delay, whether the verifier applied it within the bound.

What it does not establish:

* that the verifier was honest, or that its clock was right -- only that its own
  signed readings are internally comparable;
* that the delay was acceptable *for the receiver*: the bound is receiver
  policy, and a different receiver may set a different one;
* anything about authorization. A missed bound does not retroactively fail a
  decision the verifier was entitled to make when it made it. Promptness is
  reported beside the decision, never inside it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import ordering, revocation_applied
from .canonical import canonical_bytes

RECEIPT = "nti.revocation.receipt/1"
PROFILE = "nti.promptness.profile/1"
REPORT = "nti.promptness.report/1"
ALG = revocation_applied.ALG

# The clock domains a record may name, and the two this module will trust for a
# monotonic duration. A timestamp authority is allowed as a domain too: two
# tokens from the same authority about the same domain are comparable, and the
# record has to say so by naming that domain on both sides.
CLOCK_SOURCES = revocation_applied.CLOCK_DOMAIN_SOURCES
MONOTONIC_SOURCES = ("monotonic", "hsm-counter")

# The four answers a promptness claim can have. They are not PASS/FAIL: a
# receipt question and an authorization question cannot share a vocabulary
# without one of them being read as the other.
WITHIN = "within"
EXCEEDED = "exceeded"
NOT_EVALUABLE = "not_evaluable"
BOUND_UNSET = "bound_unset"
RESULTS = (WITHIN, EXCEEDED, NOT_EVALUABLE, BOUND_UNSET)

ESTABLISHED = revocation_applied.ESTABLISHED
CONTRADICTED = revocation_applied.CONTRADICTED
NOT_ESTABLISHED = revocation_applied.NOT_ESTABLISHED

DIMENSIONS = (
    "receipt_authenticity",
    "application_authenticity",
    "event_binding",
    "event_order",
    "clock_comparability",
    "application_delay",
)

REASON_NO_RECEIPT = "promptness_receipt_missing"
REASON_RECEIPT_UNRELIABLE = "promptness_receipt_unreliable"
REASON_NO_APPLICATION = "promptness_application_missing"
REASON_APPLICATION_UNRELIABLE = "promptness_application_unreliable"
REASON_LEGACY_APPLICATION = "promptness_application_has_no_receipt"
REASON_WRONG_VERIFIER = "promptness_verifier_mismatch"
REASON_BINDING = "promptness_receipt_application_mismatch"
REASON_CLOCK_DOMAIN = "promptness_clock_domain_mismatch"
REASON_CLOCK_SOURCE = "promptness_clock_source_mismatch"
REASON_NEGATIVE = "promptness_negative_duration"
REASON_UNCERTAIN = "promptness_uncertainty_spans_bound"
REASON_EXCEEDED = "promptness_delay_exceeded"
REASON_ORDER = "promptness_events_out_of_order"
REASON_ORDER_MISSING = "promptness_commit_missing"
REASON_ORDER_INVALID = "promptness_commit_invalid"
REASON_ORDER_EPOCH = "promptness_cross_epoch"
REASON_BOUND = "promptness_bound_unset"
REASON_BOUND_INVALID = "promptness_bound_invalid"
REASON_DUPLICATE = "promptness_duplicate_event"

TOP_MEMBERS = frozenset(
    {"schema", "verifier", "received_at", "revocation", "event", "clock", "provenance", "signature"}
)
VERIFIER_MEMBERS = frozenset({"id", "logical_id", "replica"})
REVOCATION_MEMBERS = frozenset(
    {"status_source", "status_record_digest", "authorization_id", "reason_code"}
)
EVENT_MEMBERS = frozenset({"id", "logical_id", "epoch", "sequence"})
CLOCK_MEMBERS = frozenset({"domain_id", "source", "resolution_ms", "uncertainty_ms"})
PROVENANCE_MEMBERS = frozenset({"clock_source"})
SIGNATURE_MEMBERS = frozenset({"alg", "key_id", "value"})

PROFILE_MEMBERS = frozenset(
    {"schema", "profile", "maximum_application_delay_seconds", "requires"}
)
PROFILE_REQUIRES_MEMBERS = frozenset({"committed_order", "shared_clock_domain"})


def _parse_instant(value) -> datetime | None:
    return revocation_applied._parse_instant(value)


def _fmt(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _meaningful(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _digest(document: dict) -> str:
    """The digest a commit or another record cites.

    Over the whole signed document, the same convention `nti.verifier.log-entry/1`
    uses for `record_digest`: a citation pins the exact signed artefact, so
    re-signing a record produces a different citation rather than the same one.
    """
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


# --- the receipt: "I accepted this revocation for processing" ---------------


def build_receipt(
    verifier_id: str,
    logical_verifier_id: str,
    replica_id: str,
    received_at: str,
    *,
    status_source: str,
    status_record: dict,
    event_id: str,
    epoch: int,
    sequence: int,
    clock_domain_id: str,
    clock_source: str = "monotonic",
    clock_resolution_ms: int = 1,
    clock_uncertainty_ms: int = 0,
    reason_code: str | None = None,
    authorization_id: str | None = None,
) -> dict:
    """The unsigned receipt. A receipt is a claim until it is signed and committed."""
    return {
        "schema": RECEIPT,
        "verifier": {"id": verifier_id, "logical_id": logical_verifier_id, "replica": replica_id},
        "received_at": received_at,
        "revocation": {
            "status_source": status_source,
            "status_record_digest": revocation_applied.statement_digest(status_record),
            "authorization_id": (
                authorization_id if authorization_id is not None else status_record.get("authorization_id")
            ),
            "reason_code": (
                reason_code if reason_code is not None else status_record.get("reason_code")
            ),
        },
        "event": {"id": event_id, "logical_id": logical_verifier_id, "epoch": epoch, "sequence": sequence},
        "clock": {
            "domain_id": clock_domain_id,
            "source": clock_source,
            "resolution_ms": clock_resolution_ms,
            "uncertainty_ms": clock_uncertainty_ms,
        },
        "provenance": {"clock_source": "verifier-clock"},
    }


def sign_receipt(document: dict, secret_key: bytes, public_key: bytes) -> dict:
    """Sign with the verifier's ML-DSA-87 key, the same shape applications use."""
    return revocation_applied.sign(document, secret_key, public_key)


def receipt_body(document: dict) -> bytes:
    return revocation_applied.body(document)


def receipt_digest(document: dict) -> str:
    """What an application cites in `received.digest`."""
    return _digest(document)


def _receipt_problems(document) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["the receipt is not an object"]
    schema = document.get("schema")
    if schema != RECEIPT:
        problems.append(f"schema is {schema!r}, expected {RECEIPT!r}")
    unknown = set(document) - TOP_MEMBERS
    if unknown:
        problems.append(f"unknown members {sorted(unknown)}")
    verifier = document.get("verifier") if isinstance(document.get("verifier"), dict) else None
    if verifier is None:
        problems.append("verifier is absent or not an object")
    else:
        extra = set(verifier) - VERIFIER_MEMBERS
        if extra:
            problems.append(f"verifier carries unknown members {sorted(extra)}")
        for member in ("id", "logical_id", "replica"):
            if not _meaningful(verifier.get(member)):
                problems.append(f"verifier.{member} is absent")
    if _parse_instant(document.get("received_at")) is None:
        problems.append("received_at is absent, or is not an RFC 3339 instant with an offset")
    revocation = document.get("revocation") if isinstance(document.get("revocation"), dict) else None
    if revocation is None:
        problems.append("revocation is absent or not an object")
    else:
        missing = {"status_source", "status_record_digest", "authorization_id"} - set(revocation)
        if missing:
            problems.append(f"revocation omits {sorted(missing)}")
        extra = set(revocation) - REVOCATION_MEMBERS
        if extra:
            problems.append(f"revocation carries unknown members {sorted(extra)}")
        if not _meaningful(revocation.get("status_source")):
            problems.append("revocation.status_source is absent")
    event = document.get("event") if isinstance(document.get("event"), dict) else None
    if event is None:
        problems.append("event is absent: a receipt that cannot be committed cannot be ordered")
    else:
        missing = {"id", "logical_id", "epoch", "sequence"} - set(event)
        if missing:
            problems.append(f"event omits {sorted(missing)}")
        extra = set(event) - EVENT_MEMBERS
        if extra:
            problems.append(f"event carries unknown members {sorted(extra)}")
        if not _meaningful(event.get("id")):
            problems.append("event.id is absent")
        for member in ("epoch", "sequence"):
            value = event.get(member)
            if not _is_int(value) or value < 1:
                problems.append(f"event.{member} must be a positive integer")
        if verifier is not None and event.get("logical_id") != verifier.get("logical_id"):
            problems.append(
                f"event.logical_id is {event.get('logical_id')!r} and verifier.logical_id is "
                f"{verifier.get('logical_id')!r}: the position would belong to another verifier"
            )
    clock = document.get("clock") if isinstance(document.get("clock"), dict) else None
    if clock is None:
        problems.append("clock is absent: a reading with no named clock is not a measurement")
    else:
        missing = {"domain_id", "source", "resolution_ms", "uncertainty_ms"} - set(clock)
        if missing:
            problems.append(f"clock omits {sorted(missing)}")
        extra = set(clock) - CLOCK_MEMBERS
        if extra:
            problems.append(f"clock carries unknown members {sorted(extra)}")
        if not _meaningful(clock.get("domain_id")):
            problems.append("clock.domain_id is absent")
        if clock.get("source") not in CLOCK_SOURCES:
            problems.append(f"clock.source {clock.get('source')!r} is not one of {list(CLOCK_SOURCES)}")
        for member in ("resolution_ms", "uncertainty_ms"):
            if not _is_int(clock.get(member)) or clock.get(member) < 0:
                problems.append(f"clock.{member} must be a non-negative integer")
    signature = document.get("signature")
    if not isinstance(signature, dict):
        problems.append("signature is absent: an unsigned receipt is not evidence")
    else:
        extra = set(signature) - SIGNATURE_MEMBERS
        if extra:
            problems.append(f"signature carries unknown members {sorted(extra)}")
        if signature.get("alg") != ALG:
            problems.append(f"signature.alg is {signature.get('alg')!r}, expected {ALG!r}")
        if not _meaningful(signature.get("value")):
            problems.append("signature.value is absent")
    return problems


@dataclass
class Receipt:
    """One verifier's record of having accepted a revocation, checked or not."""

    document: dict | None = None
    verified: bool = False
    why: str = ""
    problems: list[str] = field(default_factory=list)
    verifier_id: str | None = None
    logical_verifier_id: str | None = None
    replica_id: str | None = None
    received_at: datetime | None = None
    clock: dict | None = None
    revocation: dict | None = None
    event_id: str | None = None
    epoch: int | None = None
    sequence: int | None = None
    commit: dict | None = None
    commit_ok: bool | None = None
    commit_why: str = ""

    @property
    def supplied(self) -> bool:
        return self.document is not None

    def as_dict(self) -> dict:
        return {
            "verified": self.verified,
            "verifier_id": self.verifier_id,
            "logical_verifier_id": self.logical_verifier_id,
            "replica_id": self.replica_id,
            "received_at": _fmt(self.received_at),
            "clock": self.clock,
            "event_id": self.event_id,
            "position": (
                None if self.sequence is None else {"epoch": self.epoch, "sequence": self.sequence}
            ),
            "digest": None if self.document is None else receipt_digest(self.document),
            "basis": self.why,
            "problems": list(self.problems),
            "commit_verified": self.commit_ok,
            "commit_basis": self.commit_why or None,
        }


def load_receipt(
    document,
    verify,
    keys: dict[str, bytes] | None = None,
    *,
    public_key: bytes | None = None,
    expected_verifier_id: str | None = None,
    expected_logical_verifier_id: str | None = None,
    status_record: dict | None = None,
) -> Receipt:
    """Check one receipt. Never raises; a bad receipt leaves `verified` false with reasons.

    A receipt is evidence about *one* withdrawal. If the caller holds the status
    statement, the receipt has to name it: a receipt for another revocation
    measures the delay of something else.
    """
    receipt = Receipt(document=document if isinstance(document, dict) else None)
    problems = _receipt_problems(document)
    if problems:
        receipt.problems.extend(problems)
        receipt.why = "; ".join(problems)
        return receipt
    signature = document["signature"]
    if keys and public_key is None:
        public_key = keys.get(signature.get("key_id"))
    if public_key is None:
        receipt.problems.append(
            f"no key was supplied for the signer {signature.get('key_id')!r}, so the receipt's time "
            "is not authenticated"
        )
        receipt.why = "; ".join(receipt.problems)
        return receipt
    if signature.get("key_id") != revocation_applied.key_id(public_key):
        receipt.problems.append(
            f"signature.key_id is {signature.get('key_id')!r} and the supplied key is "
            f"{revocation_applied.key_id(public_key)!r}: the receipt names a key that is not the one "
            "presented"
        )
        receipt.why = "; ".join(receipt.problems)
        return receipt
    value = signature.get("value") or ""
    try:
        bytes.fromhex(value)
    except ValueError:
        receipt.problems.append("signature.value is not hex")
        receipt.why = "; ".join(receipt.problems)
        return receipt
    if not verify(signature.get("alg"), public_key, value, receipt_body(document)):
        receipt.problems.append("signature does not verify over the receipt body")
        receipt.why = "; ".join(receipt.problems)
        return receipt
    verifier_id = document["verifier"]["id"]
    if expected_verifier_id is not None and verifier_id != expected_verifier_id:
        receipt.problems.append(
            f"the receipt was issued by {verifier_id!r} and this receiver is {expected_verifier_id!r}: "
            "another verifier's receipt measures that verifier's delay"
        )
        receipt.why = "; ".join(receipt.problems)
        return receipt
    logical = document["verifier"]["logical_id"]
    if expected_logical_verifier_id is not None and logical != expected_logical_verifier_id:
        receipt.problems.append(
            f"the receipt names logical verifier {logical!r} and the application names "
            f"{expected_logical_verifier_id!r}"
        )
        receipt.why = "; ".join(receipt.problems)
        return receipt
    if status_record is not None:
        expected_source = status_record.get("status_source") or status_record.get("source")
        named = document["revocation"]
        if expected_source is not None and named.get("status_source") != expected_source:
            receipt.problems.append(
                f"the receipt names status source {named.get('status_source')!r} and the statement "
                f"held is from {expected_source!r}"
            )
        expected_digest = revocation_applied.statement_digest(status_record)
        if named.get("status_record_digest") != expected_digest:
            receipt.problems.append(
                f"the receipt names statement {named.get('status_record_digest')!r} and the statement "
                f"held digests to {expected_digest!r}"
            )
        if receipt.problems:
            receipt.why = "; ".join(receipt.problems)
            return receipt
    receipt.verified = True
    receipt.verifier_id = verifier_id
    receipt.logical_verifier_id = logical
    receipt.replica_id = document["verifier"]["replica"]
    receipt.received_at = _parse_instant(document["received_at"])
    receipt.clock = dict(document["clock"])
    receipt.revocation = dict(document["revocation"])
    event = document["event"]
    receipt.event_id, receipt.epoch, receipt.sequence = event["id"], event["epoch"], event["sequence"]
    receipt.why = f"signature verifies under {revocation_applied.key_id(public_key)}"
    return receipt


def load_receipts(documents, verify, keys=None, **kwargs) -> Receipt:
    """Check a set of receipts that should all describe one acceptance.

    Two authentic receipts that disagree about `received_at` are a conflict, not
    a choice: this returns a receipt that is *not* verified rather than picking
    the more convenient time. Copies that agree are one receipt.
    """
    if isinstance(documents, dict):
        documents = [documents]
    documents = list(documents or [])
    if not documents:
        return load_receipt(None, verify, keys, **kwargs)
    loaded = [load_receipt(document, verify, keys, **kwargs) for document in documents]
    good = [item for item in loaded if item.verified]
    if not good:
        first = loaded[0]
        for other in loaded[1:]:
            first.problems.extend(other.problems)
        first.why = "; ".join(first.problems) if first.problems else first.why
        return first
    if len(good) > 1:
        times = {item.received_at for item in good}
        events = {item.event_id for item in good}
        if len(times) > 1 or len(events) > 1:
            merged = good[0]
            merged.verified = False
            # A refused receipt must not be readable as a time: a caller that
            # ignores `verified` would otherwise subtract the first one anyway.
            merged.received_at = None
            merged.event_id = None
            merged.problems.append(
                f"{len(good)} authentic receipts describe this acceptance and disagree about "
                f"{'when it happened' if len(times) > 1 else 'which event it is'}: "
                + ", ".join(sorted(str(item.received_at) for item in good))
            )
            merged.why = "; ".join(merged.problems)
            merged.problems.append(REASON_DUPLICATE)
            return merged
    return good[0]


def load_receipt_path(path, verify, keys=None, **kwargs) -> Receipt:
    """Read one receipt from a file. An unreadable file is a problem, not an exception."""
    import json
    from pathlib import Path

    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return Receipt(problems=[f"could not read {path}: {exc}"], why=f"could not read {path}: {exc}")
    return load_receipt(document, verify, keys, **kwargs)


# The binding of a receipt or an application to its committed position. The
# application path already has this in `Application.attach_commit`; the receipt
# needs the identical rule, so it lives here once rather than twice.
def bind_commit(document: dict, kind: str, commit, membership, verify, *, keys=None):
    """Check one `nti.verifier.commit/1` against the record it claims to prove."""
    if commit is None:
        return None, "no commit proof was supplied"
    if membership is None or verify is None:
        return None, "a commit was supplied and no verifier membership was given, so it is unattributable"
    checked = ordering.check_commit(commit, membership, verify, keys=keys)
    if not checked.ok:
        return None, f"the commit does not verify: {checked.why()}"
    entry = commit["entry"]
    if entry.get("kind") != kind:
        return None, f"the committed event is {entry.get('kind')!r}, not {kind!r}"
    expected = _digest(document)
    if entry.get("record_digest") != expected:
        return None, (
            f"the committed event refers to {entry.get('record_digest')!r} and this record digests to "
            f"{expected!r}: the position belongs to another record"
        )
    return commit, None


# --- the profile: "within how long" ----------------------------------------


@dataclass
class Profile:
    """A receiver's maximum application delay. Policy, not evidence."""

    document: dict | None = None
    maximum_seconds: float | None = None
    committed_order: bool = True
    shared_clock_domain: bool = True
    problems: list[str] = field(default_factory=list)
    digest: str | None = None

    @property
    def supplies_bound(self) -> bool:
        return self.maximum_seconds is not None

    def as_dict(self) -> dict:
        return {
            "name": (self.document or {}).get("profile"),
            "digest": self.digest,
            "maximum_application_delay_seconds": self.maximum_seconds,
            "committed_order_required": self.committed_order,
            "shared_clock_domain_required": self.shared_clock_domain,
            "problems": list(self.problems),
        }


def profile_document(
    maximum_application_delay_seconds: float | None,
    *,
    name: str = "nti.revocation.promptness/1",
    committed_order: bool = True,
    shared_clock_domain: bool = True,
) -> dict:
    """The unsigned profile a receiver hands to this evaluator.

    `maximum_application_delay_seconds=None` is a legitimate document: it says
    this receiver has no bound. That is not the same as a bound of zero, and it
    is not proof of promptness.
    """
    return {
        "schema": PROFILE,
        "profile": name,
        "maximum_application_delay_seconds": maximum_application_delay_seconds,
        "requires": {
            "committed_order": committed_order,
            "shared_clock_domain": shared_clock_domain,
        },
    }


def load_profile(document=None) -> Profile:
    """Parse a profile. An absent profile is a profile with no bound, and says so."""
    profile = Profile(document=document if isinstance(document, dict) else None)
    if document is None:
        profile.problems.append("no promptness profile was supplied, so no maximum delay is defined")
        return profile
    if not isinstance(document, dict):
        profile.problems.append("the profile is not an object")
        return profile
    profile.digest = "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()
    schema = document.get("schema")
    if schema != PROFILE:
        profile.problems.append(f"schema is {schema!r}, expected {PROFILE!r}")
    unknown = set(document) - PROFILE_MEMBERS
    if unknown:
        profile.problems.append(f"unknown members {sorted(unknown)}")
    requires = document.get("requires")
    if requires is not None:
        if not isinstance(requires, dict):
            profile.problems.append("requires is not an object")
        else:
            unknown = set(requires) - PROFILE_REQUIRES_MEMBERS
            if unknown:
                profile.problems.append(f"requires carries unknown members {sorted(unknown)}")
            for member in ("committed_order", "shared_clock_domain"):
                if member in requires and not isinstance(requires[member], bool):
                    profile.problems.append(f"requires.{member} must be true or false")
            profile.committed_order = requires.get("committed_order", True)
            profile.shared_clock_domain = requires.get("shared_clock_domain", True)
    bound = document.get("maximum_application_delay_seconds")
    if bound is not None:
        if not isinstance(bound, (int, float)) or isinstance(bound, bool):
            profile.problems.append("maximum_application_delay_seconds must be a number or null")
        elif bound < 0:
            profile.problems.append("maximum_application_delay_seconds must not be negative")
        else:
            profile.maximum_seconds = float(bound)
    return profile


# --- the evaluation --------------------------------------------------------


@dataclass
class Promptness:
    """The promptness answer, beside the ordering and authorization answers."""

    result: str = NOT_EVALUABLE
    claims: dict[str, "_Claim"] = field(default_factory=dict)
    elapsed_seconds: float | None = None
    elapsed_lower: float | None = None
    elapsed_upper: float | None = None
    maximum_seconds: float | None = None
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    receipt: dict | None = None
    application: dict | None = None
    profile: dict | None = None

    def set(self, dimension: str, state: str, basis: str, evidence: list[str] | None = None) -> None:
        self.claims[dimension] = _Claim(dimension, state, basis, evidence or [])

    def state(self, dimension: str) -> str | None:
        claim = self.claims.get(dimension)
        return None if claim is None else claim.state

    def claim(self, dimension: str) -> "_Claim | None":
        return self.claims.get(dimension)

    @property
    def contradicted(self) -> list[str]:
        return sorted(name for name, claim in self.claims.items() if claim.state == CONTRADICTED)

    @property
    def not_established(self) -> list[str]:
        return sorted(name for name, claim in self.claims.items() if claim.state == NOT_ESTABLISHED)

    def as_dict(self) -> dict:
        return {
            "schema": REPORT,
            "promptness": self.result,
            "maximum_application_delay_seconds": self.maximum_seconds,
            "elapsed_seconds": self.elapsed_seconds,
            "elapsed_lower_seconds": self.elapsed_lower,
            "elapsed_upper_seconds": self.elapsed_upper,
            "rule_set": list(DIMENSIONS),
            "dimensions": {name: claim.as_dict() for name, claim in self.claims.items()},
            "contradicted_dimensions": self.contradicted,
            "not_established_dimensions": self.not_established,
            "reasons": list(self.reasons),
            "notes": list(self.notes),
            "receipt": self.receipt,
            "application": self.application,
            "profile": self.profile,
        }


# `Claim` lives in `authorization`, which this module does not otherwise need.
# One small class here keeps the report shape identical to the rest of NTI
# without importing the whole evaluator.
@dataclass
class _Claim:
    dimension: str
    state: str
    basis: str
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "state": self.state,
            "basis": self.basis,
            "evidence": list(self.evidence),
        }


def _seconds(value: timedelta) -> float:
    return value.total_seconds()


def evaluate(
    receipt: Receipt | None,
    application,
    profile: Profile | None = None,
    *,
    received_commit=None,
    applied_commit=None,
    membership=None,
    verify=None,
    keys: dict[str, bytes] | None = None,
) -> Promptness:
    """Measure the interval, then compare it with the profile's bound.

    The two questions are answered separately and never merged: `event_order`
    says the verifier committed receipt before application, `application_delay`
    says whether the interval between the readings fits the bound. Either can be
    `not_established` while the other is answered.
    """
    profile = profile if profile is not None else load_profile(None)
    answer = Promptness(maximum_seconds=profile.maximum_seconds)
    answer.profile = profile.as_dict()
    answer.receipt = receipt.as_dict() if receipt is not None else None
    answer.application = application.as_dict() if application is not None else None
    answer.notes.append(
        "promptness is evaluated beside the evidence, not inside it: it does not reorder events and "
        "it does not change the authorization answer"
    )
    for problem in profile.problems:
        answer.notes.append(f"profile: {problem}")

    # 1. The receipt.
    if receipt is None or not receipt.supplied:
        answer.set(
            "receipt_authenticity",
            NOT_ESTABLISHED,
            "no receipt record was supplied, so when the verifier accepted the revocation is unknown",
        )
        answer.reasons.append(REASON_NO_RECEIPT)
    elif not receipt.verified:
        answer.set(
            "receipt_authenticity",
            NOT_ESTABLISHED,
            f"the receipt is not usable: {receipt.why}",
            list(receipt.problems),
        )
        answer.reasons.append(REASON_RECEIPT_UNRELIABLE)
    else:
        answer.set(
            "receipt_authenticity",
            ESTABLISHED,
            f"the receipt verifies under the key of {receipt.verifier_id!r} and names received_at "
            f"{_fmt(receipt.received_at)}",
            [f"clock_domain={receipt.clock.get('domain_id')}", f"replica={receipt.replica_id}"],
        )

    # 2. The application.
    if application is None or not getattr(application, "supplied", False):
        answer.set(
            "application_authenticity",
            NOT_ESTABLISHED,
            "no application record was supplied, so whether the revocation was applied is unknown",
        )
        answer.reasons.append(REASON_NO_APPLICATION)
    elif not application.verified:
        answer.set(
            "application_authenticity",
            NOT_ESTABLISHED,
            f"the application record is not usable: {application.why}",
            list(application.problems),
        )
        answer.reasons.append(REASON_APPLICATION_UNRELIABLE)
    elif len(getattr(application, "times", []) or []) > 1:
        # `revocation_applied.load` keeps the first of several authentic times so
        # that ordering can still answer. A duration cannot: the interval would
        # depend on which one this module happened to read first.
        answer.set(
            "application_authenticity",
            NOT_ESTABLISHED,
            "several authentic application records name different applied_at times "
            f"({', '.join(_fmt(moment) for moment in application.times)}), so when it happened is "
            "not established",
        )
        answer.reasons.append(REASON_DUPLICATE)
    else:
        answer.set(
            "application_authenticity",
            ESTABLISHED,
            f"the application verifies under the key of {application.verifier_id!r} and names applied_at "
            f"{_fmt(application.applied_at)}",
            [
                f"schema={application.schema}",
                f"clock_domain={(application.clock or {}).get('domain_id')}",
            ],
        )

    receipt_ok = answer.state("receipt_authenticity") == ESTABLISHED
    application_ok = answer.state("application_authenticity") == ESTABLISHED

    # 3. Does the application name this receipt?
    if receipt_ok and application_ok:
        if application.received is None:
            if application.schema in (revocation_applied.SCHEMA, revocation_applied.SCHEMA_V2):
                answer.set(
                    "event_binding",
                    NOT_ESTABLISHED,
                    f"the application is {application.schema!r}, which predates the receipt binding, "
                    "so it cannot say which receipt it acted on",
                )
                answer.reasons.append(REASON_LEGACY_APPLICATION)
            else:
                answer.set(
                    "event_binding",
                    NOT_ESTABLISHED,
                    "the application carries no received block",
                )
                answer.reasons.append(REASON_BINDING)
        else:
            expected = receipt_digest(receipt.document)
            problems = []
            if application.received.get("digest") != expected:
                problems.append(
                    f"the application cites receipt {application.received.get('digest')!r} and the "
                    f"receipt supplied digests to {expected!r}"
                )
            if application.received.get("event_id") != receipt.event_id:
                problems.append(
                    f"the application cites receipt event {application.received.get('event_id')!r} "
                    f"and the receipt's event is {receipt.event_id!r}"
                )
            applied_revocation = (
                (application.document or {}).get("revocation")
                if isinstance((application.document or {}).get("revocation"), dict)
                else {}
            )
            if receipt.revocation.get("status_record_digest") != applied_revocation.get(
                "status_record_digest"
            ):
                problems.append(
                    "the receipt names withdrawal "
                    f"{(receipt.revocation or {}).get('status_record_digest')!r} and the application "
                    f"names {applied_revocation.get('status_record_digest')!r}: a duration "
                    "between two withdrawals is not a duration"
                )
            if application.logical_verifier_id != receipt.logical_verifier_id:
                problems.append(
                    f"the application belongs to logical verifier "
                    f"{application.logical_verifier_id!r} and the receipt to "
                    f"{receipt.logical_verifier_id!r}"
                )
            if problems:
                # Two authentic records disagree about which withdrawal was
                # applied. That is not missing evidence: it is conflicting
                # evidence, and a duration built on it would be a duration
                # between two different events.
                answer.set("event_binding", CONTRADICTED, "; ".join(problems))
                answer.reasons.append(REASON_BINDING)
            else:
                answer.set(
                    "event_binding",
                    ESTABLISHED,
                    "the application cites this receipt by digest and event id, under one logical verifier",
                )

    # 4. Did the log commit receipt before application?
    if profile.committed_order:
        if not receipt_ok or not application_ok:
            answer.set(
                "event_order",
                NOT_ESTABLISHED,
                "the order of the two events cannot be asked until both records are authentic",
            )
            answer.reasons.append(REASON_ORDER_MISSING)
        else:
            problems = []
            if received_commit is None:
                problems.append("no commit proof was supplied for the receipt event")
            if applied_commit is None:
                problems.append("no commit proof was supplied for the application event")
            if problems:
                answer.set("event_order", NOT_ESTABLISHED, "; ".join(problems))
                answer.reasons.append(REASON_ORDER_MISSING)
            else:
                state, basis, evidence, reason = _order_claim(
                    received_commit, applied_commit, membership, verify, keys
                )
                answer.set("event_order", state, basis, evidence)
                if reason is not None:
                    answer.reasons.append(reason)

    # 5. Are the two readings from one clock?
    if receipt_ok and application_ok:
        answer.set("clock_comparability", *_clock_claim(receipt, application, profile, answer))
    else:
        answer.set(
            "clock_comparability",
            NOT_ESTABLISHED,
            "the two readings cannot be compared until both records are authentic",
        )

    # 6. The interval against the bound.
    _delay_claim(answer, receipt, application, profile)

    # 7. The answer.
    if not profile.supplies_bound:
        answer.result = BOUND_UNSET
        if REASON_BOUND not in answer.reasons:
            answer.reasons.append(REASON_BOUND)
    elif answer.state("application_delay") == CONTRADICTED:
        answer.result = EXCEEDED
    elif all(answer.state(name) == ESTABLISHED for name in DIMENSIONS):
        answer.result = WITHIN
    else:
        answer.result = NOT_EVALUABLE
    return answer


def _order_claim(received_commit, applied_commit, membership=None, verify=None, keys=None):
    """Committed positions compare receipt and application. Clocks do not enter here.

    The comparison is delegated to `ordering.order`, which is the one place that
    knows what a position means: it refuses two different entries at one
    position, a later entry that does not chain to the earlier one, positions
    from two logs, and positions from two epochs. A duration is only computable
    once that answer is `ORDER_BEFORE`.
    """
    for name, commit in (("receipt", received_commit), ("application", applied_commit)):
        if commit is None:
            return NOT_ESTABLISHED, f"no commit proof was supplied for the {name} event", [], REASON_ORDER_MISSING
    expected = {
        "receipt": ordering.KIND_REVOCATION_RECEIVED,
        "application": ordering.KIND_REVOCATION_APPLIED,
    }
    for name, commit in (("receipt", received_commit), ("application", applied_commit)):
        kind = (commit.get("entry") or {}).get("kind")
        if kind != expected[name]:
            return (
                NOT_ESTABLISHED,
                f"the {name} proof commits {kind!r}, not {expected[name]!r}",
                [],
                REASON_ORDER_INVALID,
            )
    if membership is None or verify is None:
        return (
            NOT_ESTABLISHED,
            "no verifier membership was supplied, so no committed position can be held to a replica set",
            [],
            REASON_ORDER_MISSING,
        )
    answer = ordering.order(received_commit, applied_commit, membership, verify, keys=keys)
    if answer.state == ordering.ORDER_BEFORE:
        return ESTABLISHED, answer.basis, list(answer.evidence), None
    if answer.state == ordering.ORDER_AFTER:
        return (
            CONTRADICTED,
            answer.basis + ": the revocation was applied before it was received",
            list(answer.evidence),
            REASON_ORDER,
        )
    if answer.state == ordering.ORDER_CONFLICTING:
        return CONTRADICTED, answer.basis, list(answer.evidence), REASON_ORDER
    reason = REASON_ORDER_MISSING
    if answer.reason == ordering.REASON_CROSS_EPOCH:
        reason = REASON_ORDER_EPOCH
    elif answer.reason in (ordering.REASON_INVALID, ordering.REASON_HISTORY):
        reason = REASON_ORDER_INVALID
    return NOT_ESTABLISHED, answer.basis, list(answer.evidence), reason


def _clock_claim(receipt: Receipt, application, profile: Profile, answer: Promptness):
    receipt_clock = receipt.clock or {}
    applied_clock = application.clock or {}
    if application.clock is None:
        return (
            NOT_ESTABLISHED,
            f"the application is {application.schema!r}, which names no clock domain, so its reading "
            "cannot be compared with the receipt's",
            [],
        )
    receipt_domain, applied_domain = receipt_clock.get("domain_id"), applied_clock.get("domain_id")
    evidence = [
        f"receipt_domain={receipt_domain}",
        f"application_domain={applied_domain}",
        f"receipt_source={receipt_clock.get('source')}",
        f"application_source={applied_clock.get('source')}",
    ]
    if receipt_domain != applied_domain:
        return (
            NOT_ESTABLISHED,
            f"the receipt was read on {receipt_domain!r} and the application on {applied_domain!r}: "
            "two clocks are not one duration, and this build does not assume they agree",
            evidence,
        )
    if receipt_clock.get("source") != applied_clock.get("source"):
        return (
            NOT_ESTABLISHED,
            f"the two readings name the same domain but different sources "
            f"({receipt_clock.get('source')!r} and {applied_clock.get('source')!r})",
            evidence,
        )
    source = receipt_clock.get("source")
    if source not in MONOTONIC_SOURCES and source != "timestamp-authority":
        return (NOT_ESTABLISHED, f"clock source {source!r} is not usable for a duration", evidence)
    return (
        ESTABLISHED,
        f"both readings come from clock domain {receipt_domain!r} ({source})",
        evidence,
    )


def _delay_claim(answer: Promptness, receipt, application, profile: Profile) -> None:
    """The interval and the bound, with the uncertainty that decides 'on the line'."""
    if answer.state("clock_comparability") != ESTABLISHED:
        answer.set(
            "application_delay",
            NOT_ESTABLISHED,
            "no interval exists until the two readings are known to come from one clock",
        )
        return
    if answer.state("event_order") != ESTABLISHED:
        answer.set(
            "application_delay",
            NOT_ESTABLISHED,
            "the events are not ordered, so the interval would be between two points of unknown order",
        )
        return
    delta = _seconds(application.applied_at - receipt.received_at)
    receipt_uncertainty = max(
        receipt.clock.get("uncertainty_ms", 0) / 1000.0,
        getattr(receipt, "uncertainty_seconds", 0) or 0,
    )
    applied_uncertainty = max(
        (application.clock or {}).get("uncertainty_ms", 0) / 1000.0,
        _seconds(getattr(application, "uncertainty", timedelta(0))),
    )
    resolution = (
        receipt.clock.get("resolution_ms", 0) / 1000.0
        + (application.clock or {}).get("resolution_ms", 0) / 1000.0
    )
    uncertainty = receipt_uncertainty + applied_uncertainty + resolution
    answer.elapsed_seconds = round(delta, 6)
    answer.elapsed_lower = round(delta - uncertainty, 6)
    answer.elapsed_upper = round(delta + uncertainty, 6)
    evidence = [
        f"received_at={_fmt(receipt.received_at)}",
        f"applied_at={_fmt(application.applied_at)}",
        f"uncertainty_seconds={round(uncertainty, 6)}",
    ]
    if delta < -uncertainty:
        answer.set(
            "application_delay",
            CONTRADICTED,
            f"the application is stamped {abs(delta):.6f}s before the receipt on one monotonic "
            "domain: a record was relabelled",
            evidence,
        )
        answer.reasons.append(REASON_NEGATIVE)
        return
    if not profile.supplies_bound:
        answer.set(
            "application_delay",
            NOT_ESTABLISHED,
            f"the interval is {delta:.6f}s (+/- {uncertainty:.6f}s) and the profile defines no "
            "maximum application delay, so no bound was met or missed",
            evidence,
        )
        return
    bound = profile.maximum_seconds
    evidence.append(f"maximum_application_delay_seconds={bound}")
    if answer.elapsed_upper <= bound:
        answer.set(
            "application_delay",
            ESTABLISHED,
            f"the whole interval [{answer.elapsed_lower:.6f}s, {answer.elapsed_upper:.6f}s] is inside "
            f"the {bound}s bound",
            evidence,
        )
        return
    if answer.elapsed_lower > bound:
        answer.set(
            "application_delay",
            CONTRADICTED,
            f"the whole interval [{answer.elapsed_lower:.6f}s, {answer.elapsed_upper:.6f}s] is outside "
            f"the {bound}s bound: the verifier applied the revocation late",
            evidence,
        )
        answer.reasons.append(REASON_EXCEEDED)
        return
    answer.set(
        "application_delay",
        NOT_ESTABLISHED,
        f"the interval [{answer.elapsed_lower:.6f}s, {answer.elapsed_upper:.6f}s] straddles the "
        f"{bound}s bound, so neither meeting it nor missing it is established",
        evidence,
    )
    answer.reasons.append(REASON_UNCERTAIN)


# --- handing the answer to a receiver ---------------------------------------

# A promptness answer is not a verdict, so it cannot be a disposition. What a
# receiver can do with it is name the condition under which its own HOLD should
# be reconsidered. These conditions are the shape `nti.receiver.policy/1`
# already accepts (`reliance.CONDITION_PROMPTNESS_DIMENSION`), so a receiver that
# wants promptness in its policy writes it in the same place as every other
# machine-checkable condition.
CONDITION_KIND = "promptness-dimension"
# The state a dimension has to reach for the condition to be satisfied. A
# contradicted dimension is not waiting for anything: it is a finding.
CONDITION_TARGET = {
    ESTABLISHED: ESTABLISHED,
    NOT_ESTABLISHED: ESTABLISHED,
    CONTRADICTED: CONTRADICTED,
}


def conditions(answer: Promptness) -> list[dict]:
    """The conditions a receiver would need met before re-deciding, one per dimension.

    Every dimension that is not `established` gets a machine-checkable condition.
    A `contradicted` dimension is stated as what it is: the condition is that the
    dimension stays contradicted, because evidence cannot be un-contradicted by
    waiting, and a receiver that sees one is holding a finding rather than a gap.
    """
    out: list[dict] = []
    for name in DIMENSIONS:
        state = answer.state(name)
        if state is None or state == ESTABLISHED:
            continue
        claim = answer.claim(name)
        out.append(
            {
                "kind": CONDITION_KIND,
                "dimension": name,
                "state": CONDITION_TARGET.get(state, ESTABLISHED),
                "observed": state,
                "basis": "" if claim is None else claim.basis,
            }
        )
    return out


def hold_suggestion(answer: Promptness, owner: str, deadline_seconds: int) -> dict:
    """A HOLD block a receiver may adopt as its own policy, or refuse.

    The receiver's policy is the only thing that decides whether to hold, and
    this function is not policy: it returns a document shaped like
    `nti.receiver.policy/1`'s `hold`, with the owner and deadline the caller
    supplied. A caller that adopts it is making a receiver decision, which is
    recorded as one.
    """
    unmet = [name for name in DIMENSIONS if answer.state(name) not in (None, ESTABLISHED)]
    contradicted = answer.contradicted
    if not unmet:
        condition = "the promptness profile is met; re-decide on the evidence alone"
    elif contradicted:
        condition = (
            f"promptness {', '.join(contradicted)} is contradicted; hold pending an owner finding"
        )
    else:
        condition = (
            "promptness " + ", ".join(unmet) + " must be established under the receiver's profile"
        )
    hold = {
        "owner": owner,
        "condition": condition,
        "deadline_seconds": deadline_seconds,
    }
    if unmet:
        hold["condition_check"] = {
            "kind": CONDITION_KIND,
            "dimension": unmet[0],
            "state": CONDITION_TARGET.get(answer.state(unmet[0]), ESTABLISHED),
        }
    return hold
