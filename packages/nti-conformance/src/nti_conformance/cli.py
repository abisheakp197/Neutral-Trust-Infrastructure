"""Command line entry point: verify a signature with an independent implementation."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

from . import anchor as anchor_policy
from . import authorization as authz
from . import authorization_v7 as authz_v7
from . import status_evidence
from . import jcs
from .authority_publication import PUBLICATION_SCHEMA
from . import ordering
from . import revocation_applied
from .authority_state_lookup import (
    DEFAULT_MAX_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    AuthorityStateLookupError,
    InvalidAuthorityStateURL,
    fetch_authority_state,
)
from .canonical import (
    LEAF_PREFIX,
    NODE_PREFIX,
    DuplicateKeyError,
    canonical_bytes,
    key_id,
    loads_strict,
    merkle_root,
    sha256_hex,
)


class _Ed25519:
    """Ed25519 through `cryptography`, in the shape the ALGS table expects.

    It is registered because a producer's format may be Ed25519 (VAID, Creduent)
    and refusing to check a signature that can be checked is not caution. What
    the registration does not do is let an Ed25519 signature stand as a
    post-quantum one: `PROFILE_ALGORITHMS` decides which algorithms each profile
    admits, and the claim block always says whether the algorithm is quantum
    safe.
    """

    pk_len = 32
    sig_len = 64
    quantum_safe = False

    @staticmethod
    def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise RuntimeError(
                "Ed25519 verification needs the `cryptography` package; install it or use an "
                "ML-DSA profile"
            ) from exc
        if len(pk) != 32 or len(signature) != 64:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(signature, message)
            return True
        except Exception:
            return False


# name -> (implementation, public key bytes, signature bytes) per FIPS 204
ALGS = {
    "ML-DSA-87": (ML_DSA_87, 2592, 4627),
    "ML-DSA-65": (ML_DSA_65, 1952, 3309),
    "ML-DSA-44": (ML_DSA_44, 1312, 2420),
    "Ed25519": (_Ed25519, 32, 64),
}
QUANTUM_SAFE = {"ML-DSA-87": True, "ML-DSA-65": True, "ML-DSA-44": True, "Ed25519": False}
PQ_ALGS = ("ML-DSA-87", "ML-DSA-65", "ML-DSA-44")

V4 = "nti.receipt.pq/4"
V5 = "nti.receipt.pq/5"
V6 = "nti.receipt.pq/6"
# The revision whose evidence carries a delegating grant, the rule it was
# evaluated under, the statement its revocation was read from, and the
# parameters the action used -- the five questions /5 cannot answer.
V7 = "nti.receipt.pq/7"
# One list, shared with the dimension layer: the revisions whose rule set has no
# decision, status or authority object.
V3_SCHEMAS = authz.PRE_DECISION_SCHEMAS
# A classical profile, so that a format which signs with Ed25519 can be carried
# without relabelling it as post-quantum. It is not a downgrade of /4 or /5: it
# is a different schema, and a verifier always reports which one it checked.
ED25519_V1 = "nti.receipt.ed25519/1"

PROFILE_WIMSE_V1 = "nti.wimse.interop/1"
PROFILE_WIMSE_V2 = "nti.wimse.interop/2"
PROFILE_WIMSE_V3 = "nti.wimse.interop/3"
PROFILE_WIMSE = PROFILE_WIMSE_V3
WIMSE_PROFILES = (PROFILE_WIMSE_V1, PROFILE_WIMSE_V2, PROFILE_WIMSE_V3)

# Which signature algorithms each rule set admits. A `.pq` schema that arrives
# signed with a classical algorithm is not a weaker pass: it is a receipt that
# does not conform to the profile it names, and saying so is the point of having
# the table.
PROFILE_ALGORITHMS = {
    V4: PQ_ALGS,
    V7: PQ_ALGS,
    V5: PQ_ALGS,
    V6: PQ_ALGS,
    ED25519_V1: ("Ed25519",),
    PROFILE_WIMSE_V1: PQ_ALGS,
    PROFILE_WIMSE_V2: PQ_ALGS,
    PROFILE_WIMSE_V3: PQ_ALGS,
    "nti.receipt.pq/2": PQ_ALGS,
    "nti.receipt.pq/3": PQ_ALGS,
}

# The overall evidence verdict is three-valued. A gate reads this, a report
# quotes it, and a caller who compares strings against an older release must not
# see a fourth word appear.
PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
# A layer that never ran has not passed. Reporting PASS for it would say the
# question was answered when it was not asked, and reporting FAIL would invent a
# finding. It gets its own word *at the layer*, ranked above PASS and below
# INCONCLUSIVE: an unasked question cannot be outvoted into a clean answer. It is
# never an overall verdict -- an applicable layer that was not evaluated makes
# the evidence INCONCLUSIVE with the reason NOT_EVALUABLE below.
NOT_EVALUATED = "NOT EVALUATED"
# A receipt that poses no question to a layer has not passed it either. Saying
# PASS there is the mistake this word exists to prevent: a base /4 receipt with
# no observation block asks nothing about authority, and "PASS" reads as an
# answer. It is the layer's own third word for "nothing to answer", ranked with
# PASS because it neither raises nor lowers the overall verdict.
NOT_APPLICABLE = "NOT APPLICABLE"
# Why the answer is not a clean PASS. NOT_EVALUABLE is "the evidence needed to
# ask the question is absent or could not be bound to this receipt"; STALE is
# "the evidence was read and does not describe the instant asked about". An
# INCONCLUSIVE always carries at least one; a FAIL carries one only when a layer
# above the refusing one never ran, so a code never tells a gate to take a FAIL
# as repairable.
NOT_EVALUABLE = "NOT_EVALUABLE"
STALE = "STALE"
REASON_CODES = (NOT_EVALUABLE, STALE)
# Where the authority layer's answer came from, re-exported so a caller that
# reads the report can name the values without a second import. The definitions
# live in `status_evidence` because the receiver policy reads the same words.
EVIDENCE_STATUS_SOURCE = status_evidence.EVIDENCE_STATUS_SOURCE
EVIDENCE_ISSUER_ACCOUNT = status_evidence.EVIDENCE_ISSUER_ACCOUNT
EVIDENCE_UNVERIFIED_SOURCE = status_evidence.EVIDENCE_UNVERIFIED_SOURCE
EVIDENCE_ABSENT = status_evidence.EVIDENCE_ABSENT
AUTHORITY_EVIDENCE = status_evidence.AUTHORITY_EVIDENCE
LAYER_SEVERITY = {PASS: 0, NOT_APPLICABLE: 0, NOT_EVALUATED: 1, INCONCLUSIVE: 2, FAIL: 3}
# Layer states collapse into the three overall verdicts here, in one place, so
# no path can return a fourth overall word by accident. NOT APPLICABLE collapses
# to PASS because a layer nobody asked about neither raises nor lowers the answer.
OVERALL_FROM_LAYER = {
    PASS: PASS,
    NOT_APPLICABLE: PASS,
    NOT_EVALUATED: INCONCLUSIVE,
    INCONCLUSIVE: INCONCLUSIVE,
    FAIL: FAIL,
}
SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}

EXIT_VERIFIED = 0
EXIT_REJECTED = 1
EXIT_INCONCLUSIVE = 2
# A usage error must not share an exit code with INCONCLUSIVE. A caller has to
# be able to tell "the evidence is inconclusive" from "I called it wrong", and
# a CI gate that treats both as the same number will one day treat a malformed
# invocation as a finding. 64 is EX_USAGE.
EXIT_USAGE = 64
# A file that carries the same key twice is not a receipt this tool can read, and
# it must not look like a finding either. 65 is EX_DATAERR: the input is the
# problem, not the evidence and not the invocation.
EXIT_MALFORMED = 65

# How old a status read may be, relative to issued_at, before the authority
# layer stops answering. Zero disables the check.
STATUS_MAX_AGE_SECONDS = 300

V4_ACTION_KEYS = ("actor", "capability_id", "capability_token_ref", "payload_hash", "signer_id")
V4_STATUS_KEYS = (
    "reported_mode",
    "reason_code",
    "source_id",
    "response_digest",
    "revoked_at",
    "recorded_at",
)

# The WIMSE projection moves signer_id to the top level, where the actor cannot
# overwrite it, and replaces observed_status with receiver_observation.
WIMSE_V1_TOP_LEVEL_KEYS = (
    "receipt_id",
    "issued_at",
    "action",
    "decision",
    "merkle_root",
    "signer_id",
    "receiver_observation",
)
WIMSE_V1_OBSERVATION_KEYS = (
    "attempt_id",
    "log_id",
    "source_id",
    "response_digest",
    "recorded_at",
    "observed_through",
    "revoked_at",
    "arrivals",
    "submission_sealed",
)

# Revision 2 binds the signing key identifier into the Merkle root (slot 5) and
# requires the status read to say which source answered, at which version, with
# which response, and when. The fields that make a receipt checkable at all stay
# in the integrity layer; the fields that make its claim well founded move to
# the authority layer, so a reader can see which layer refused.
WIMSE_V2_TOP_LEVEL_KEYS = WIMSE_V1_TOP_LEVEL_KEYS + ("signing_key_id",)
WIMSE_V2_INTEGRITY_OBSERVATION_KEYS = ("arrivals", "submission_sealed")
WIMSE_V2_AUTHORITY_OBSERVATION_KEYS = WIMSE_V1_OBSERVATION_KEYS + ("source_version",)
WIMSE_V2_PROVENANCE_KEYS = ("source_id", "source_version", "response_digest", "recorded_at")
WIMSE_V2_ACTION_KEYS = ("actor", "capability_id", "capability_token_ref", "payload_hash")

# Revision 3 adds the neutral anchor. It is committed by a sixth slot and the
# key is required to be present even when the value is null, so dropping an
# anchor changes the root: a receipt cannot be downgraded from anchored to
# unanchored after signing, and a revision 2 receipt cannot be relabelled as
# revision 3.
WIMSE_V3_TOP_LEVEL_KEYS = WIMSE_V2_TOP_LEVEL_KEYS + ("anchor",)


@dataclass
class Checks:
    """Two layers, reported apart, and one answer derived from both.

    A reader has to be able to see whether a refusal came from the bytes (the
    document is not intact) or from the claim (the document is intact and the
    claim does not stand). Collapsing them into one word hides that.
    """

    integrity_failures: list[str] = field(default_factory=list)
    integrity_undecidable: list[str] = field(default_factory=list)
    # None means the signature was never examined, because an earlier rule
    # returned first. False means it was examined and failed. The difference
    # matters: "not examined" and "valid" are different claims, and only one of
    # them is safe to make. A failure is also recorded in `integrity_failures`,
    # so every reader of the layer verdict keeps seeing it.
    signature_ok: bool | None = None
    authority_failures: list[str] = field(default_factory=list)
    authority_undecidable: list[str] = field(default_factory=list)
    # Whether the authority questions were actually put. False when an earlier
    # rule refused the receipt or could not read it, in which case the layer
    # reports NOT EVALUATED rather than borrowing the integrity answer.
    authority_evaluated: bool = False
    # Whether this receipt poses those questions at all. A signature-only receipt
    # asks nothing of this layer, so an unevaluated layer there is a vacuous answer
    # and not a missing one. A WIMSE profile or a /6 receipt does ask, whether or
    # not the block is present: its absence is the gap, not the question.
    authority_applicable: bool = False
    # What the authority answer rests on: `status_source` when a supplied status
    # response verified and bound to this receipt, `issuer_account` when the
    # answer came from the receipt's own root-bound status fields, `absent` when
    # a response was required and none arrived, `unverified_status_source` when
    # one arrived and could not be tied to the receipt. None when the layer was
    # not applicable or was never reached, so "no answer" and "an answer from
    # nowhere" stay distinguishable.
    authority_evidence: str | None = None
    # None means the layer is not part of this receipt's rule set. An empty list
    # means the layer was checked and found nothing, which is a different claim.
    anchor_failures: list[str] | None = None
    anchor_undecidable: list[str] | None = None
    clearing_failures: list[str] | None = None
    clearing_undecidable: list[str] | None = None
    notes: list[str] = field(default_factory=list)
    # The undecidable findings that say "this answer does not describe the
    # instant asked about" rather than "this answer is missing something". They
    # are what turns a freshness gap into the STALE reason instead of the
    # generic NOT_EVALUABLE one.
    stale_findings: list[str] = field(default_factory=list)
    # What the receipt establishes beyond "the bytes are intact": filled in by
    # `authorization.evaluate`. It is a report, not a verdict, so a caller can
    # read each dimension instead of trusting one word.
    authorization: object | None = None
    # Set when the caller asked for authorized execution to be established, or
    # when the receipt's own schema requires it (/6).
    require_authorized_execution: bool = False

    @property
    def integrity(self) -> str:
        return verdict(self.integrity_failures, self.integrity_undecidable)

    @property
    def signature(self) -> str | None:
        if self.signature_ok is None:
            return None
        return "PASS" if self.signature_ok else "FAIL"

    def check_signature(self, ok: bool, alg: str) -> None:
        self.signature_ok = ok
        if not ok:
            self.integrity_failures.append(f"{alg} signature does not verify over the receipt body")

    @property
    def authority(self) -> str:
        # A definite contradiction outranks everything below it: the receipt
        # says two incompatible things, and that stands whether or not the rest
        # of the layer could be reached.
        if self.authority_failures:
            return FAIL
        # With no contradiction found, a layer that was never put to its
        # questions has no answer -- not a favourable one. An integrity failure
        # stops here, and reporting PASS would claim the question was answered.
        # A layer nobody asked about has no answer to give. Reporting PASS made
        # an unasked question look answered, which is the one thing a reader
        # cannot check from the receipt; NOT APPLICABLE says what happened.
        if not self.authority_applicable:
            return NOT_APPLICABLE
        if not self.authority_evaluated:
            return NOT_EVALUATED
        return INCONCLUSIVE if self.authority_undecidable else PASS

    @property
    def anchor(self) -> str | None:
        if self.anchor_failures is None:
            return None
        return verdict(self.anchor_failures, self.anchor_undecidable or [])

    @property
    def clearing(self) -> str | None:
        if self.clearing_failures is None:
            return None
        return verdict(self.clearing_failures, self.clearing_undecidable or [])

    @property
    def final(self) -> str:
        """The overall evidence verdict: PASS, FAIL or INCONCLUSIVE.

        Layer states collapse through `OVERALL_FROM_LAYER`, so a layer that was
        never reached makes the evidence INCONCLUSIVE rather than minting a
        fourth overall word, and `reasons` says which of the two caused it.
        """
        return overall(self.integrity, self.authority, self.anchor, self.clearing)

    @property
    def reason_codes(self) -> list[str]:
        """Why the answer is not a clean PASS, as codes rather than prose.

        NOT_EVALUABLE means the evidence needed to ask the question is absent or
        could not be bound to this receipt. STALE means the evidence was read and
        does not describe the instant asked about. Only the two receipt layers
        contribute: the anchor and clearing layers carry their own explanations
        and are documented with their own vocabulary.
        """
        codes: list[str] = []
        if self.integrity == INCONCLUSIVE:
            codes.append(NOT_EVALUABLE)
        if self.authority_applicable and self.authority in (NOT_EVALUATED, INCONCLUSIVE):
            undecided = [
                finding for finding in self.authority_undecidable
                if finding not in self.stale_findings
            ]
            if self.authority == NOT_EVALUATED or undecided:
                codes.append(NOT_EVALUABLE)
            if self.stale_findings:
                codes.append(STALE)
        seen: dict[str, None] = {}
        for code in codes:
            seen.setdefault(code, None)
        return list(seen)

    @property
    def failures(self) -> list[str]:
        return (
            self.integrity_failures
            + self.authority_failures
            + (self.anchor_failures or [])
            + (self.clearing_failures or [])
        )

    @property
    def undecidable(self) -> list[str]:
        return (
            self.integrity_undecidable
            + self.authority_undecidable
            + (self.anchor_undecidable or [])
            + (self.clearing_undecidable or [])
        )

    def set_layer(self, name: str, layer) -> None:
        setattr(self, f"{name}_failures", list(layer.failures))
        setattr(self, f"{name}_undecidable", list(layer.undecidable))
        self.notes.extend(layer.notes)


def _is_file(value: str) -> bool:
    """Whether *value* names a file, without assuming it could be a path at all.

    An ML-DSA-87 public key is 2592 bytes, so its hex form is 5184 characters.
    Handing that to `Path.exists()` raises OSError ENAMETOOLONG rather than
    returning False, which turned a perfectly good hex key into a crash.
    """
    if len(value) > 4096:
        return False
    try:
        path = Path(value)
        return path.exists() and path.is_file()
    except OSError:
        return False


def _read(value: str, what: str) -> bytes:
    """Accept a path, a hex string, or '-' for stdin."""
    if value == "-":
        return sys.stdin.buffer.read()
    if _is_file(value):
        return Path(value).read_bytes()
    try:
        return bytes.fromhex(value.strip())
    except ValueError:
        raise SystemExit(f"{what}: neither a readable file nor a hex string")


def _read_key(value: str) -> bytes:
    """A public key is usually a file of hex text; decode that, keep binary as is."""
    if value != "-" and _is_file(value):
        raw = Path(value).read_bytes()
        try:
            return bytes.fromhex(raw.strip().decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return raw
    return _read(value, "public key")


def v4_leaves(receipt: dict) -> list[str]:
    """The four digests a /4 root commits to, all recomputed from the receipt."""
    return [
        sha256_hex(canonical_bytes(receipt["action"])),
        sha256_hex(canonical_bytes({"decision": receipt["decision"]})),
        sha256_hex(canonical_bytes(receipt["observed_status"])),
        sha256_hex(
            canonical_bytes({"receipt_id": receipt["receipt_id"], "issued_at": receipt["issued_at"]})
        ),
    ]


def v5_leaves(receipt: dict) -> list[str]:
    """The five digests a /5 root commits to: /4's four, plus the authority."""
    authority = receipt.get("authority")
    if not isinstance(authority, dict):
        raise ValueError("a /5 receipt must carry an authority object to be rooted")
    return v4_leaves(receipt) + [sha256_hex(canonical_bytes(authority))]


def v7_leaves(receipt: dict) -> list[str]:
    """The six digests a /7 root commits to: /5's five, plus the delegation chain.

    The delegation slot is rooted even when the chain is empty, so that a
    receipt cannot move evidence out of the root by deleting the array: the
    digest of `[]` is a value too, and it is the one the root must name.
    """
    authority = receipt.get("authority")
    if not isinstance(authority, dict):
        raise ValueError("a /7 receipt must carry an authority object to be rooted")
    delegation = receipt.get("delegation")
    if not isinstance(delegation, list):
        raise ValueError("a /7 receipt must carry a delegation array to be rooted")
    return v4_leaves(receipt) + [
        sha256_hex(canonical_bytes(authority)),
        sha256_hex(canonical_bytes({"delegation": delegation})),
    ]


def wimse_leaves(receipt: dict, profile: str | None = None) -> list[str]:
    """The slots a WIMSE projection root commits to, recomputed from the receipt.

    Identical content under a different name is not identical content. A leaf
    built from the wrong member changes the root, so the name has to be read
    rather than guessed.

    Revision 2 adds a fifth slot for signing_key_id. That identifier names which
    key signed, and a verifier that selects a key by that name is only safe if
    the name is committed by the root: otherwise the name can be re-pointed at
    another key after signing. Revision 1 has no such slot, which is why the two
    revisions must never be checked with each other's recipe.
    """
    profile = profile or receipt.get("profile")
    leaves = [
        sha256_hex(canonical_bytes(receipt["action"])),
        sha256_hex(canonical_bytes({"decision": receipt["decision"]})),
        sha256_hex(canonical_bytes(receipt["receiver_observation"])),
        sha256_hex(
            canonical_bytes({"receipt_id": receipt["receipt_id"], "issued_at": receipt["issued_at"]})
        ),
    ]
    if profile in (PROFILE_WIMSE_V2, PROFILE_WIMSE_V3):
        leaves.append(sha256_hex(canonical_bytes({"signing_key_id": receipt["signing_key_id"]})))
    if profile == PROFILE_WIMSE_V3:
        leaves.append(sha256_hex(canonical_bytes({"anchor": receipt["anchor"]})))
    return leaves


def _signature_ok(alg: str, pk: bytes, sig_hex: str, body: bytes) -> bool:
    if alg not in ALGS:
        return False
    try:
        return bool(ALGS[alg][0].verify(pk, body, bytes.fromhex(sig_hex)))
    except Exception:
        return False


def operator_binding(receipt: dict) -> dict:
    """Who signed, and whether that is the operator the actor names.

    The actor is a URI of the form scheme:id@operator, which is the only way a
    receipt states which operator an agent ran under. When the actor does not
    carry an operator, the comparison cannot be made and the answer is None
    rather than a guess.
    """
    action = receipt.get("action") or {}
    actor = action.get("actor") or ""
    # The WIMSE projection puts signer_id at the top level so the actor cannot
    # carry its own answer; the base shape keeps it inside action.
    signer = action.get("signer_id") or receipt.get("signer_id")
    actor_operator = actor.rsplit("@", 1)[1] if "@" in actor else None
    same = None
    if actor_operator is not None and signer is not None:
        same = actor_operator == signer
    return {"actor": actor, "actor_operator": actor_operator, "signer_id": signer, "same_operator": same}


def _out_of_scope(declared, receipt: dict, requested: str | None = None) -> str:
    """Say which rule set the receipt belongs to, and why this one does not apply."""
    target = requested or PROFILE_WIMSE
    if declared in WIMSE_PROFILES:
        return (
            f"receipt declares {declared}, you asked for {target}. The two revisions use different "
            "Merkle recipes, so a receipt is only checked under the revision it names"
        )
    if declared is None and "observed_status" in receipt:
        return (
            "base nti.receipt.pq/4 receipt: no profile discriminator, carries observed_status. "
            f"Out of scope for profile {target}; adjudicate it under the observed_status rules."
        )
    if declared is None:
        return (
            "no profile discriminator: the receipt does not say which rule set applies, "
            "and this verifier does not guess from field names"
        )
    return f"unrecognised profile {declared!r}: refusing to fall back to base rules"


def _timestamp(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _arrival_verdict(checks: Checks, decision, arrivals: int, sealed: bool, observed_through) -> None:
    """What the arrival count establishes, given what the decision was.

    The two decisions ask opposite questions of the same number. A Deny that was
    honoured is a sealed window with no arrival in it; an arrival after a Deny is
    the violation. An Allow is the reverse: it expects an arrival, and a sealed
    window with none shows the permitted action never happened. Reading the count
    without the decision turns both of those into the wrong answer, which is what
    an undifferentiated "non-arrival is established" failure did.
    """
    if decision == "Deny":
        if arrivals > 0:
            checks.authority_failures.append(
                f"{arrivals} arrival(s) after a Deny: the submission was refused and evidence of it "
                "arriving anyway contradicts the halt"
            )
            return
        if sealed:
            return
        checks.authority_undecidable.append(
            "zero arrivals after a Deny but the submission is not sealed: the observation covers "
            f"only up to {observed_through}, so a later arrival cannot be ruled out"
        )
        return
    if arrivals > 0:
        return
    if sealed:
        checks.authority_failures.append(
            "decision Allow with zero arrivals over a sealed submission: the action was permitted "
            "and the closed window records that it never arrived"
        )
        return
    checks.authority_undecidable.append(
        "zero arrivals with the submission not sealed: the observation covers only up to "
        f"{observed_through}, so the absence of an arrival is not established"
    )


def _check_freshness(recorded_at, issued_at, max_age: int) -> tuple[list[str], list[str], list[str]]:
    """Return (failures, undecidable, reason) for the age of a status read.

    A status answer is evidence about an instant. Without a bound on how far
    that instant may sit from the decision, a receipt can present a read from
    last year as if it settled today, and every field still verifies.

    The third return value names the subset of findings that are freshness
    findings, so the caller can report later that the answer went STALE rather
    than that it could not be evaluated at all. A timestamp that cannot be read
    is not a freshness finding: nothing was placed on the timeline to be stale.
    """
    if max_age <= 0:
        return [], [], []
    recorded = _timestamp(recorded_at)
    issued = _timestamp(issued_at)
    if recorded is None or issued is None:
        return [], ["recorded_at or issued_at is not an RFC 3339 timestamp, so status age is unknown"], []
    age = (issued - recorded).total_seconds()
    if age < 0:
        finding = (
            f"status was recorded {abs(int(age))}s after the receipt was issued: the ordering is "
            "impossible, so either a clock or the record is wrong and neither can be told apart"
        )
        return [], [finding], [finding]
    if age > max_age:
        finding = (
            f"status was recorded {int(age)}s before issue, beyond the {max_age}s freshness window: "
            "the answer may have changed since it was read"
        )
        return [], [finding], [finding]
    return [], [], []


def _check_wimse_v1(receipt: dict, pk: bytes) -> Checks:
    """Revision 1, frozen: same fields, four leaves, no signing_key_id.

    It is kept because its receipts are published interop artifacts with pinned
    roots. It does not require source_version, and that gap is reported as a
    note rather than repaired here, because repairing it would change the rule
    set under receipts that already exist.
    """
    checks = Checks()
    checks.notes.append(
        f"{PROFILE_WIMSE_V1} predates the status-provenance requirement: it carries no "
        f"source_version and no signing_key_id. {PROFILE_WIMSE_V2} requires both"
    )
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        checks.integrity_undecidable.append(f"algorithm {alg!r} is not one this tool can check")
        return checks

    missing = [key for key in WIMSE_V1_TOP_LEVEL_KEYS if key not in receipt]
    if missing:
        checks.integrity_undecidable.append(f"receipt is missing {', '.join(missing)}")
        return checks

    observation = receipt["receiver_observation"]
    if not isinstance(observation, dict):
        checks.integrity_undecidable.append("receiver_observation is not an object")
        return checks
    absent = [key for key in WIMSE_V1_OBSERVATION_KEYS if key not in observation]
    if absent:
        checks.integrity_undecidable.append(f"receiver_observation is missing {', '.join(absent)}")
        return checks

    arrivals = observation["arrivals"]
    sealed = observation["submission_sealed"]
    if not isinstance(arrivals, int) or isinstance(arrivals, bool) or arrivals < 0:
        checks.integrity_undecidable.append(f"arrivals is {arrivals!r}, expected a non-negative integer")
        return checks
    if not isinstance(sealed, bool):
        checks.integrity_undecidable.append(f"submission_sealed is {sealed!r}, expected a boolean")
        return checks
    if receipt["decision"] not in ("Allow", "Deny"):
        checks.integrity_undecidable.append(
            f"decision is {receipt['decision']!r}, expected Allow or Deny"
        )
        return checks
    if not isinstance(receipt["action"], dict):
        checks.integrity_undecidable.append("action is not an object")
        return checks

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})
    expected = merkle_root(wimse_leaves(receipt, PROFILE_WIMSE_V1))
    if receipt["merkle_root"] != expected:
        checks.integrity_failures.append(
            f"merkle root is {receipt['merkle_root']}, recomputed {expected}"
        )
    checks.check_signature(_signature_ok(alg, pk, sig_hex, body), alg)
    if checks.integrity_failures:
        return checks

    checks.authority_evaluated = True
    _arrival_verdict(checks, receipt["decision"], arrivals, sealed, observation.get("observed_through"))
    return checks


def _check_wimse_v2plus(receipt: dict, pk: bytes, max_age: int, profile: str) -> Checks:
    """Revisions 2 and 3 share these two layers: the key identifier is root-bound
    and status provenance is required.

    The verdict is the arrival verdict, not the decision. A receipt can carry
    decision Allow and still fail the arrival question, and this function must
    report both without letting either answer stand in for the other.
    """
    checks = Checks()
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        checks.integrity_undecidable.append(f"algorithm {alg!r} is not one this tool can check")
        return checks

    top_level = WIMSE_V3_TOP_LEVEL_KEYS if profile == PROFILE_WIMSE_V3 else WIMSE_V2_TOP_LEVEL_KEYS
    missing = [key for key in top_level if key not in receipt]
    if missing:
        checks.integrity_undecidable.append(f"receipt is missing {', '.join(missing)}")
        return checks

    observation = receipt["receiver_observation"]
    if not isinstance(observation, dict):
        checks.integrity_undecidable.append("receiver_observation is not an object")
        return checks
    absent = [key for key in WIMSE_V2_INTEGRITY_OBSERVATION_KEYS if key not in observation]
    if absent:
        checks.integrity_undecidable.append(
            f"receiver_observation is missing {', '.join(absent)}: the arrival claim cannot be read"
        )
        return checks
    if not isinstance(receipt["action"], dict):
        checks.integrity_undecidable.append("action is not an object")
        return checks

    arrivals = observation["arrivals"]
    sealed = observation["submission_sealed"]
    if not isinstance(arrivals, int) or isinstance(arrivals, bool) or arrivals < 0:
        checks.integrity_undecidable.append(f"arrivals is {arrivals!r}, expected a non-negative integer")
        return checks
    if not isinstance(sealed, bool):
        checks.integrity_undecidable.append(f"submission_sealed is {sealed!r}, expected a boolean")
        return checks
    if receipt["decision"] not in ("Allow", "Deny"):
        checks.integrity_undecidable.append(
            f"decision is {receipt['decision']!r}, expected Allow or Deny"
        )
        return checks

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})
    expected = merkle_root(wimse_leaves(receipt, profile))
    if receipt["merkle_root"] != expected:
        checks.integrity_failures.append(
            f"merkle root is {receipt['merkle_root']}, recomputed {expected}"
        )
    checks.check_signature(_signature_ok(alg, pk, sig_hex, body), alg)
    declared_key = receipt["signing_key_id"]
    actual_key = key_id(pk)
    if declared_key != actual_key:
        checks.integrity_failures.append(
            f"signing_key_id is {declared_key}, but the key supplied is {actual_key}"
        )
    if checks.integrity_failures:
        return checks

    checks.authority_evaluated = True
    absent = [key for key in WIMSE_V2_AUTHORITY_OBSERVATION_KEYS if key not in observation]
    if absent:
        checks.authority_undecidable.append(
            f"receiver_observation is missing {', '.join(absent)}: status cannot be adjudicated"
        )
    else:
        empty = [key for key in WIMSE_V2_PROVENANCE_KEYS if observation.get(key) in (None, "")]
        if empty:
            checks.authority_undecidable.append(
                f"status provenance is empty: {', '.join(empty)}. A status answer with no digest, "
                "source, version or read time cannot be checked against anything"
            )

    absent = [key for key in WIMSE_V2_ACTION_KEYS if not receipt["action"].get(key)]
    if absent:
        checks.authority_undecidable.append(
            f"action is missing {', '.join(absent)}: the grant this decision rests on is not named"
        )

    failures, undecidable, stale = _check_freshness(
        observation.get("recorded_at"), receipt["issued_at"], max_age
    )
    checks.authority_failures.extend(failures)
    checks.authority_undecidable.extend(undecidable)
    checks.stale_findings.extend(stale)

    _arrival_verdict(checks, receipt["decision"], arrivals, sealed, observation.get("observed_through"))
    return checks


def _check_wimse_v3(
    receipt: dict,
    pk: bytes,
    max_age: int,
    mode: str,
    trust_store: dict | None,
    state: dict | None,
) -> Checks:
    """Revision 3: revisions 2's two layers, plus a neutral anchor and single use.

    The anchor layer answers "is this redemption in a log this deployment
    accepts, and did that log give one answer". The clearing layer answers "is
    this the only redemption of this token". They stay apart because they fail
    for different reasons: a missing anchor is an unadjudicable claim, while a
    second redemption of one token is a proven duplicate.

    The status anchor policy is applied before the shared layers run, because it
    can tighten the freshness window the authority layer uses.
    """
    observation = receipt.get("receiver_observation")
    effective_age = max_age
    policy_notes: list[str] = []

    if trust_store is not None and isinstance(observation, dict):
        source = anchor_policy.accepted_status_source(trust_store, observation.get("source_id"))
        if source is None:
            policy_notes.append(
                f"source_id {observation.get('source_id')!r} is not an accepted status anchor in "
                f"{trust_store.get('policy_id')!r}: the status answer comes from an operator this "
                "deployment does not accept"
            )
        else:
            versions = source.get("source_versions") or []
            if versions and observation.get("source_version") not in versions:
                policy_notes.append(
                    f"source_version {observation.get('source_version')!r} is not one of the versions "
                    f"accepted for {source.get('source_id')!r}"
                )
            policy_age = source.get("max_age_seconds")
            if isinstance(policy_age, int) and policy_age >= 0:
                effective_age = policy_age if effective_age <= 0 else min(effective_age, policy_age)

    checks = _check_wimse_v2plus(receipt, pk, effective_age, PROFILE_WIMSE_V3)
    checks.authority_undecidable.extend(policy_notes)

    anchor = receipt.get("anchor")
    checks.set_layer(
        "anchor",
        anchor_policy.check_anchor(
            receipt=receipt,
            anchor=anchor,
            trust_store=trust_store,
            state=state,
            mode=mode,
            verify=_signature_ok,
        ),
    )
    checks.set_layer(
        "clearing",
        anchor_policy.check_clearing(receipt=receipt, anchor=anchor, state=state, mode=mode),
    )
    return checks


def _check_expected_effect(receipt: dict, expected: str | None) -> tuple[list[str], list[str]]:
    """Compare the signed effect digest with the one the caller authorised.

    Without this input a verifier can only ask "is this receipt intact". It
    cannot ask "is this the effect somebody approved", and a gate that signs the
    wrong effect produces a receipt that passes every other check. The
    comparison is opt-in so that existing verdicts do not move, and it lives in
    the integrity layer because it compares signed content against a supplied
    expectation rather than making a new claim about the world.

    A receipt that carries no action.payload_hash cannot be compared, which is
    an unknown rather than a contradiction.
    """
    if expected is None:
        return [], []
    # Receipts carry a bare digest, but every key id in this repository is
    # written with the prefix, so callers paste it. Accept either spelling
    # rather than calling a valid digest malformed.
    digest = expected[7:] if isinstance(expected, str) and expected.startswith("sha256:") else expected
    if not isinstance(digest, str) or len(digest) != 64:
        return [], [
            f"the expected effect digest {expected!r} is not a sha256 digest: pass 64 hex "
            "characters, with or without a 'sha256:' prefix"
        ]
    expected = digest
    action = receipt.get("action")
    actual = action.get("payload_hash") if isinstance(action, dict) else None
    if not actual:
        return [], [
            "the receipt carries no action.payload_hash, so the effect it commits to cannot be "
            "compared with the effect that was authorised"
        ]
    if actual != expected:
        return [
            f"action.payload_hash is {actual}, but the authorised effect is {expected}: the receipt "
            "commits to an effect nobody approved"
        ], []
    return [], []


def _status_response_findings(
    checks: Checks,
    receipt: dict,
    *,
    status_response,
    status_key: bytes | None,
    status_source: str | None,
    accepted_versions,
    max_age: int,
    keys,
    require: bool,
) -> None:
    """Place a signed status response into the authority layer.

    Three states, not two. A response that is supplied and contradicts the
    receipt is a failure. A response that is supplied and cannot be tied to the
    receipt is an unknown. And when none is supplied, the receiver has to be told
    which of two questions it just answered: the issuer's account of the status,
    or the status source's own statement. A PASS resting on the first is worth
    keeping -- the fields are root-bound -- but it is not the second, and saying
    so is the difference between a verdict a reader can weigh and one they
    cannot.
    """
    if status_response is not None:
        loaded = status_evidence.load_status_response(
            status_response, _signature_ok, status_key, keys, source="supplied status response"
        )
        failures, undecidable = status_evidence.check_against_receipt(
            loaded,
            receipt,
            max_age=max_age,
            expected_source=status_source,
            accepted_versions=accepted_versions,
        )
        checks.authority_failures.extend(failures)
        checks.authority_undecidable.extend(undecidable)
        checks.stale_findings.extend(loaded.stale)
        checks.authority_evidence = (
            EVIDENCE_STATUS_SOURCE if loaded.verified else EVIDENCE_UNVERIFIED_SOURCE
        )
        if loaded.verified:
            checks.notes.append(
                f"status response verified: signed by {loaded.document.get('source_id')!r} under "
                f"{loaded.signer_key_id}, hashing to {status_evidence.status_digest(loaded.document)}"
            )
        return
    if require:
        checks.authority_undecidable.append(
            "a signed status response was required and none was supplied: the authority question "
            "was answered, if at all, from the issuer's own account of what the source said"
        )
        checks.authority_evidence = EVIDENCE_ABSENT
        return
    if checks.authority_applicable and checks.authority_evaluated:
        checks.authority_evidence = EVIDENCE_ISSUER_ACCOUNT
    if checks.authority == PASS:
        checks.notes.append(
            "authority PASS rests on status provenance the issuer wrote into the receipt. Those "
            "fields are root-bound, so they cannot be edited; they are still the issuer's account. "
            "Pass --status-evidence to require the status source's own signature"
        )


def check_receipt(
    receipt: dict,
    pk: bytes,
    profile: str | None = None,
    max_status_age: int = STATUS_MAX_AGE_SECONDS,
    mode: str = anchor_policy.LOCAL,
    trust_store: dict | None = None,
    state: dict | None = None,
    expected_payload_hash: str | None = None,
    policy: str | None = None,
    evaluate_at: str | None = None,
    authority_state=None,
    authorizer_key: bytes | None = None,
    signer_key_id: str | None = None,
    require_authorized_execution: bool = False,
    keys: dict[str, bytes] | None = None,
    policy_document: dict | None = None,
    admission_policy: dict | None = None,
    max_depth: int = 0,
    identities: dict[str, str] | None = None,
    publication: dict | None = None,
    publication_key: bytes | None = None,
    publication_log_id: str | None = None,
    require_append_only: bool = False,
    publication_error: str | None = None,
    status_response=None,
    status_key: bytes | None = None,
    status_source: str | None = None,
    accepted_status_versions=None,
    require_status_response: bool = False,
    revocation_application=None,
    decision_commit=None,
    decision_problem=None,
    verifier_membership=None,
    verifier_checkpoint=None,
    verifier_keys=None,
    require_verifier_ordering: bool = False,
) -> Checks:
    """Check a receipt and report each layer separately.

    Dispatch is on the profile discriminator, never on field names. A receipt
    that declares no profile and carries observed_status is a base /4 receipt
    and is checked under those rules; asked for as a WIMSE projection it is out
    of scope, which is an INCONCLUSIVE answer and not an error.

    After the layers run, the authorization report is filled in. Its
    contradictions are failures in every mode, because a receipt that names one
    approved effect and commits to another contradicts itself. Its gaps only
    move the verdict when authorized execution was asked for, since "the
    evidence does not settle it" is not the same finding as "the receipt is
    wrong" and must not silently become one.
    """
    declared = receipt.get("profile")
    checks = _dispatch(receipt, pk, profile, max_status_age, mode, trust_store, state)
    checks.authority_applicable = bool(
        receipt.get("observed_status")
        or receipt.get("receiver_observation")
        or status_response
        or declared in (PROFILE_WIMSE_V1, PROFILE_WIMSE_V2, PROFILE_WIMSE_V3)
        or receipt.get("schema") == V6
    )
    failures, undecidable = _check_expected_effect(receipt, expected_payload_hash)
    checks.integrity_failures.extend(failures)
    checks.integrity_undecidable.extend(undecidable)

    report = authz.evaluate(
        receipt,
        integrity=checks.integrity,
        authority_verdict=checks.authority,
        signature_verdict=checks.signature,
        policy=policy,
        evaluate_at=evaluate_at,
        authority_state=authority_state,
        authorizer_key=authorizer_key,
        verifier=lambda alg, key, sig_hex, body: _signature_ok(alg, key, sig_hex, body),
        signer_key_id=signer_key_id,
        expected_payload_hash=expected_payload_hash,
        keys=keys,
        policy_document=policy_document,
        admission_policy=admission_policy,
        max_depth=max_depth,
        identities=identities,
        publication=publication,
        publication_key=publication_key,
        publication_log_id=publication_log_id,
        require_append_only=require_append_only,
        publication_error=publication_error,
        revocation_application=revocation_application,
        decision_commit=decision_commit,
        decision_problem=decision_problem,
        verifier_membership=verifier_membership,
        verifier_checkpoint=verifier_checkpoint,
        verifier_keys=keys,
        require_verifier_ordering=require_verifier_ordering,
    )
    checks.authorization = report
    checks.require_authorized_execution = require_authorized_execution or receipt.get("schema") == V6
    checks.authority_failures.extend(report.failures)
    if checks.require_authorized_execution:
        if report.authorized_execution == authz.CONTRADICTED:
            checks.authority_failures.append(
                "authorized execution was required and is contradicted by this receipt"
            )
        elif report.authorized_execution != authz.ESTABLISHED:
            missing = [
                name
                for name, claim in report.claims.items()
                if claim.state != authz.ESTABLISHED
            ]
            checks.authority_undecidable.append(
                "authorized execution was required and is not established: "
                + ", ".join(f"{name} {report.claims[name].state}" for name in missing)
            )
    else:
        checks.authority_undecidable.extend(report.undecidable)
    # Last, so the note about what an unaccompanied PASS rests on sees the
    # authority layer as it will be reported rather than as it stood midway.
    _status_response_findings(
        checks,
        receipt,
        status_response=status_response,
        status_key=status_key,
        status_source=status_source,
        accepted_versions=accepted_status_versions,
        max_age=max_status_age,
        keys=keys,
        require=require_status_response,
    )
    checks.notes.extend(report.notes)
    return checks


def _dispatch(
    receipt: dict,
    pk: bytes,
    profile: str | None,
    max_status_age: int,
    mode: str,
    trust_store: dict | None,
    state: dict | None,
) -> Checks:
    declared = receipt.get("profile")

    if profile == V4 and declared is None:
        return _check_base(receipt, pk, max_status_age)
    if profile and profile != declared:
        checks = Checks()
        checks.integrity_undecidable.append(_out_of_scope(declared, receipt, profile))
        return checks
    if declared == PROFILE_WIMSE_V1:
        return _check_wimse_v1(receipt, pk)
    if declared == PROFILE_WIMSE_V2:
        return _check_wimse_v2plus(receipt, pk, max_status_age, PROFILE_WIMSE_V2)
    if declared == PROFILE_WIMSE_V3:
        return _check_wimse_v3(receipt, pk, max_status_age, mode, trust_store, state)
    if declared is not None:
        checks = Checks()
        checks.integrity_undecidable.append(_out_of_scope(declared, receipt, profile))
        return checks
    return _check_base(receipt, pk, max_status_age)


def _check_base(receipt: dict, pk: bytes, max_age: int = STATUS_MAX_AGE_SECONDS) -> Checks:
    """Check a receipt with no profile discriminator, by schema."""
    checks = Checks()
    schema = receipt.get("schema")
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        checks.integrity_undecidable.append(f"algorithm {alg!r} is not one this tool can check")
        return checks
    allowed = PROFILE_ALGORITHMS.get(schema) if schema else None
    if allowed and alg not in allowed:
        message = (
            f"algorithm {alg} is not admitted by {schema}: that rule set admits "
            f"{', '.join(allowed)}"
        )
        if alg in QUANTUM_SAFE and not schema.startswith("nti.receipt.ed25519"):
            message += (
                ". A classical signature over a document that names a post-quantum rule set is a "
                "different claim, not a weaker pass: use the classical profile if that is what "
                "the producer signs"
            )
        checks.integrity_failures.append(message)
        return checks

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})

    if schema in (V4, V5, V6, V7, ED25519_V1):
        required = ["receipt_id", "issued_at", "action", "decision", "observed_status", "merkle_root"]
        if schema in (V5, V6, V7):
            required.append("authority")
        if schema == V7:
            required.append("delegation")
        missing = [key for key in required if key not in receipt]
        if missing:
            checks.integrity_undecidable.append(f"receipt is missing {', '.join(missing)}")
            return checks
        if not isinstance(receipt["action"], dict) or not isinstance(receipt["observed_status"], dict):
            checks.integrity_undecidable.append("action or observed_status is not an object")
            return checks
        if "diagnostics" in receipt and not isinstance(receipt["diagnostics"], dict):
            checks.integrity_undecidable.append("diagnostics is present but is not an object")
            return checks
        absent = [key for key in V4_ACTION_KEYS if not receipt["action"].get(key)]
        if absent:
            checks.integrity_undecidable.append(f"action is missing {', '.join(absent)}")
            return checks
        absent = [key for key in V4_STATUS_KEYS if key not in receipt["observed_status"]]
        if absent:
            checks.integrity_undecidable.append(f"observed_status is missing {', '.join(absent)}")
            return checks
        if receipt["decision"] not in ("Allow", "Deny"):
            checks.integrity_undecidable.append(
                f"decision is {receipt['decision']!r}, expected Allow or Deny"
            )
            return checks

        if schema in (V5, V6, V7):
            authority = receipt["authority"]
            if not isinstance(authority, dict):
                checks.integrity_undecidable.append("authority is not an object")
                return checks
            for key in ("schema", "authorization_id", "authorizer_id", "authorizer_key_id",
                        "approved_effect_digest", "scope", "authorized_at", "expires_at",
                        "signature"):
                if key not in authority:
                    checks.integrity_undecidable.append(f"authority is missing {key}")
                    return checks
            named = sha256_hex(canonical_bytes({
                key: value for key, value in authority.items()
                if key not in ("signature", "authorization_id")
            }))
            if authority.get("authorization_id") != "sha256:" + named:
                checks.integrity_failures.append(
                    f"authority.authorization_id is {authority.get('authorization_id')}, "
                    f"recomputed sha256:{named}"
                )
            expected = merkle_root(v7_leaves(receipt) if schema == V7 else v5_leaves(receipt))
        else:
            expected = merkle_root(v4_leaves(receipt))
        if receipt["merkle_root"] != expected:
            checks.integrity_failures.append(
                f"merkle root is {receipt['merkle_root']}, recomputed {expected}"
            )
        checks.check_signature(_signature_ok(alg, pk, sig_hex, body), alg)
        if checks.integrity_failures:
            return checks

        status = receipt["observed_status"]
        checks.authority_evaluated = True
        if status.get("reported_mode") == "policy_constant":
            empty = [key for key in ("source_id", "response_digest") if not status.get(key)]
            if empty:
                checks.authority_undecidable.append(
                    f"reported_mode is policy_constant but {', '.join(empty)} is empty: "
                    "a constant answer that names no source cannot be checked"
                )
        if status.get("reason_code") == "revoked" and status.get("revoked_at") is None:
            checks.authority_undecidable.append(
                "reason_code is revoked but revoked_at is null: when the revocation took effect "
                "is not recorded, so a decision taken before it cannot be told from one after"
            )
        failures, undecidable, stale = _check_freshness(
            status.get("recorded_at"), receipt["issued_at"], max_age
        )
        checks.authority_failures.extend(failures)
        checks.authority_undecidable.extend(undecidable)
        checks.stale_findings.extend(stale)
        return checks

    if schema in V3_SCHEMAS:
        leaves = receipt.get("leaves")
        if not isinstance(leaves, list) or not leaves:
            checks.integrity_undecidable.append("receipt carries no leaves")
            return checks
        domain = receipt.get("merkle_domain") or {}
        if domain.get("leaf_prefix") != LEAF_PREFIX or domain.get("node_prefix") != NODE_PREFIX:
            checks.integrity_undecidable.append("merkle_domain does not name this project's prefixes")
            return checks
        expected = merkle_root(leaves)
        if receipt.get("merkle_root") != expected:
            checks.integrity_failures.append(
                f"merkle root is {receipt.get('merkle_root')}, recomputed {expected}"
            )
        checks.check_signature(_signature_ok(alg, pk, sig_hex, body), alg)
        return checks

    checks.integrity_undecidable.append(f"schema {schema!r} is not one this tool implements")
    return checks


EXIT_FOR = {
    PASS: EXIT_VERIFIED,
    FAIL: EXIT_REJECTED,
    INCONCLUSIVE: EXIT_INCONCLUSIVE,
    NOT_EVALUATED: EXIT_INCONCLUSIVE,
}


def verdict(failures: list[str], undecidable: list[str]) -> str:
    """A definite failure outranks an unknown.

    If the evidence can be shown false, "we could not check something else" does
    not soften that into INCONCLUSIVE. The unknown is still listed beside the
    verdict, so nothing is hidden by the precedence.
    """
    if failures:
        return FAIL
    if undecidable:
        return INCONCLUSIVE
    return PASS


def overall(*layers: str | None) -> str:
    """Collapse layer states into the three-valued overall evidence verdict.

    A definite contradiction is FAIL. A layer that was not evaluated, or one
    whose question could not be answered, is INCONCLUSIVE -- the evidence does
    not settle it, which is not the same claim as "the receipt is wrong".
    """
    states = [state for state in layers if state]
    if not states:
        return INCONCLUSIVE
    return max((OVERALL_FROM_LAYER[state] for state in states), key=SEVERITY.__getitem__)


def report(
    receipt: dict,
    checks: Checks,
    as_json: bool,
    binding: dict | None = None,
    expected_payload_hash: str | None = None,
) -> int:
    schema = receipt.get("schema")
    profile = receipt.get("profile")
    decision = receipt.get("decision")
    final = checks.final

    if as_json:
        payload = {
            "schema": schema,
            "profile": profile,
            "decision": decision,
            "integrity_verdict": checks.integrity,
            "authority_verdict": checks.authority,
            "authority_evaluated": checks.authority_evaluated,
            "authority_applicable": checks.authority_applicable,
            "authority_evidence": checks.authority_evidence,
            "final_verdict": final,
            "exit_code": EXIT_FOR[final],
            # Why the overall verdict came out as it did, as codes. Present even
            # when empty, so a caller can read one key rather than infer absence.
            "reasons": checks.reason_codes,
            "integrity": {
                "failures": checks.integrity_failures,
                "undecidable": checks.integrity_undecidable,
            },
            "authority": {
                "failures": checks.authority_failures,
                "undecidable": checks.authority_undecidable,
            },
            # Kept so a caller written against 0.3.x keeps working: this is the
            # final verdict, not a separate judgement.
            "evidence_verdict": final,
            "failures": checks.failures,
            "undecidable": checks.undecidable,
        }
        if checks.notes:
            payload["notes"] = checks.notes
        if checks.anchor is not None:
            payload["anchor_verdict"] = checks.anchor
            payload["anchor"] = {
                "failures": checks.anchor_failures,
                "undecidable": checks.anchor_undecidable,
            }
        if checks.clearing is not None:
            payload["clearing_verdict"] = checks.clearing
            payload["clearing"] = {
                "failures": checks.clearing_failures,
                "undecidable": checks.clearing_undecidable,
            }
        if binding is not None:
            payload["operator_binding"] = binding
        if expected_payload_hash is not None:
            payload["expected_payload_hash"] = expected_payload_hash
        claims = getattr(checks, "authorization", None)
        if claims is not None:
            payload["claims"] = claims.as_dict()
            comparison, comparison_basis = authz.comparison_status(receipt, expected_payload_hash)
            payload["authorization_status"] = claims.authorized_execution
            payload["authorization_comparison"] = comparison
            payload["authorization_comparison_basis"] = comparison_basis
            payload["requires_authorized_execution"] = checks.require_authorized_execution
            payload["signature_quantum_safe"] = QUANTUM_SAFE.get(
                ((receipt.get("signature") or {}).get("alg")), None
            )
        print(json.dumps(payload))
    else:
        head = f"{final}: {profile or schema}"
        if decision:
            head += f" decision={decision}"
        print(head)
        if final != PASS and checks.reason_codes:
            print(f"  reason: {', '.join(checks.reason_codes)}")
        layers = [
            ("integrity", checks.integrity, checks.integrity_failures, checks.integrity_undecidable),
            ("authority", checks.authority, checks.authority_failures, checks.authority_undecidable),
        ]
        if checks.anchor is not None:
            layers.append(
                ("anchor", checks.anchor, checks.anchor_failures or [], checks.anchor_undecidable or [])
            )
        if checks.clearing is not None:
            layers.append(
                (
                    "clearing",
                    checks.clearing,
                    checks.clearing_failures or [],
                    checks.clearing_undecidable or [],
                )
            )
        for label, layer, failures, undecidable in layers:
            print(f"  {label}: {layer}")
            if layer == NOT_EVALUATED:
                print(
                    "    -    not evaluated: the receipt did not reach this layer's questions, "
                    "so its answer is absent rather than favourable"
                )
            for item in failures:
                print(f"    FAIL {item}")
            for item in undecidable:
                print(f"    ?    {item}")
        for note in checks.notes:
            print(f"  note {note}")
        claims = getattr(checks, "authorization", None)
        if claims is not None:
            print(f"  authorized execution: {claims.authorized_execution}")
            for name, claim in claims.claims.items():
                if claim.state != authz.ESTABLISHED:
                    print(f"    {claim.state:15} {name}: {claim.basis}")
            if claims.authorized_execution != authz.ESTABLISHED:
                print(
                    "  NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes "
                    "are intact and attributable. It does not answer whether the effect was "
                    "authorised; the dimensions listed are what stands between this receipt and "
                    "that claim."
                )
        if binding is not None and binding.get("signer_id"):
            same = binding.get("same_operator")
            relation = {
                True: "same operator as actor",
                False: "different operator from actor",
                None: "actor names no operator",
            }[same]
            print(f"  signer {binding['signer_id']} ({relation})")
    return EXIT_FOR[final]


def _diagnose(alg: str, pk: bytes, sig: bytes, ok: bool) -> str:
    """Say what the failure was, since a bare false is not actionable."""
    if alg not in ALGS:
        return f"unknown algorithm {alg!r}"
    impl, pk_len, sig_len = ALGS[alg]
    if len(pk) != pk_len:
        return f"public key is {len(pk)} bytes, {alg} needs {pk_len}"
    if len(sig) != sig_len:
        return f"signature is {len(sig)} bytes, {alg} needs {sig_len}"
    return f"{alg} signature verifies" if ok else f"{alg} signature does not verify"


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error, and 2 is INCONCLUSIVE here."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="nti-conformance",
        description="Verify an ML-DSA signature, or an NTI receipt, with an implementation the signer did not write.",
    )
    parser.add_argument("--alg", default="ML-DSA-87", help="ML-DSA-87 (default), ML-DSA-65, ML-DSA-44, Ed25519")
    parser.add_argument("--public-key", help="public key: file path, hex, or -")
    parser.add_argument("--signature", help="signature: file path, hex, or -")
    parser.add_argument("--message", help="message: file path, hex, or -")
    parser.add_argument("--receipt", help="an NTI receipt JSON file; the signature is taken from it")
    parser.add_argument(
        "--pair",
        nargs=2,
        metavar=("A", "B"),
        help="two receipts sharing a receiver log; the exit code follows the more severe verdict",
    )
    parser.add_argument(
        "--profile",
        help=f"force a rule set ({PROFILE_WIMSE_V1}, {PROFILE_WIMSE_V2} or {V4}); "
        "by default the receipt's own profile decides",
    )
    parser.add_argument(
        "--max-status-age",
        type=int,
        default=STATUS_MAX_AGE_SECONDS,
        metavar="SECONDS",
        help="how old a status read may be relative to issued_at before the authority layer "
        f"stops answering (default {STATUS_MAX_AGE_SECONDS}, 0 disables)",
    )
    parser.add_argument(
        "--mode",
        choices=anchor_policy.MODES,
        default=anchor_policy.LOCAL,
        help="local allows an offline receipt with no anchor; high-assurance requires an accepted "
        "neutral anchor and a global ordering proof (default local)",
    )
    parser.add_argument(
        "--trust-store",
        metavar="PATH",
        help=f"accepted-log and status-anchor policy ({anchor_policy.TRUST_STORE_SCHEMA})",
    )
    parser.add_argument(
        "--anchor-state",
        metavar="PATH",
        help=f"checkpoints and redemptions observed elsewhere, for equivocation and replay checks "
        f"({anchor_policy.ANCHOR_STATE_SCHEMA})",
    )
    parser.add_argument(
        "--expected-payload-hash",
        metavar="SHA256",
        help="the effect digest that was authorised; a receipt committing to another effect is a "
        "definite failure rather than an unknown (issue 161)",
    )
    parser.add_argument(
        "--policy",
        choices=authz.POLICIES,
        metavar="NAME",
        help="the instant authority is evaluated at: "
        + ", ".join(authz.POLICIES)
        + " (default: authority-at-signing for the claims block only)",
    )
    parser.add_argument(
        "--evaluate-at",
        metavar="RFC3339",
        help="evaluate authority at this explicit instant; required by authority-at-instant",
    )
    parser.add_argument(
        "--authority-state",
        metavar="PATH",
        action="append",
        help=f"a signed statement about an authority's window and revocation ({authz.AUTHORITY_STATE_SCHEMA}); "
        "repeat it to supply several statements about the same grant",
    )
    parser.add_argument(
        "--authority-state-url",
        metavar="URL",
        action="append",
        help="fetch a signed authority-state statement from an HTTP(S) endpoint at verification "
        "time; repeat it to read several endpoints",
    )
    parser.add_argument(
        "--authority-state-timeout",
        metavar="SECONDS",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"timeout for --authority-state-url (default: {DEFAULT_TIMEOUT_SECONDS:g})",
    )
    parser.add_argument(
        "--authority-state-max-bytes",
        metavar="N",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"maximum response size for --authority-state-url (default: {DEFAULT_MAX_BYTES})",
    )
    parser.add_argument(
        "--revocation-application",
        metavar="PATH",
        action="append",
        help="this verifier's own signed record of when it applied a revocation "
        f"({revocation_applied.SCHEMA}). It orders the verifier's decision against the revocation; "
        "the authority's revoked_at is never used as the order. Repeatable, so conflicting records "
        "can be presented and are reported as a conflict",
    )
    parser.add_argument(
        "--revocation-application-key",
        metavar="KEY",
        help="public key of the verifier that signed --revocation-application: file path, hex, or -. "
        "Without it the key id must resolve through --keyring",
    )
    parser.add_argument(
        "--revocation-commit",
        metavar="PATH",
        help="nti.verifier.commit/1 proving where the logical verifier committed --revocation-application",
    )
    parser.add_argument(
        "--decision-commit",
        metavar="PATH",
        help="nti.verifier.commit/1 proving where the logical verifier committed the decision in this "
        "receipt; needed to order a revocation against a decision by committed position",
    )
    parser.add_argument(
        "--verifier-membership",
        metavar="PATH",
        help="nti.verifier.membership/1: the replica set and quorum this receiver is willing to believe",
    )
    parser.add_argument(
        "--verifier-checkpoint",
        metavar="PATH",
        help="nti.verifier.checkpoint/1 to anchor the commits against, so a rolled-back history is "
        "detectable",
    )
    parser.add_argument(
        "--require-verifier-ordering",
        action="store_true",
        help="require a committed position for both the revocation application and the decision; a "
        "deployment that runs replicas should pass this, because without it a record's own clock is "
        "still accepted for evidence that predates positions",
    )
    parser.add_argument(
        "--revocation-verifier-id",
        metavar="ID",
        help="the only verifier whose application record this receiver accepts as its own",
    )
    parser.add_argument(
        "--require-append-only-revocation",
        action="store_true",
        help="require a verified append-only publication for the revocation question; a current "
        "signed statement alone is then not enough to pass",
    )
    parser.add_argument(
        "--authority-publication",
        metavar="PATH",
        help=f"a signed append-only publication record ({PUBLICATION_SCHEMA}); read with "
        "--authority-publication-key and --authority-publication-log-id",
    )
    parser.add_argument(
        "--authority-publication-url",
        metavar="URL",
        help="fetch a signed append-only publication record at verification time",
    )
    parser.add_argument(
        "--authority-publication-timeout",
        metavar="SECONDS",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"timeout for --authority-publication-url (default: {DEFAULT_TIMEOUT_SECONDS:g})",
    )
    parser.add_argument(
        "--authority-publication-max-bytes",
        metavar="N",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"maximum response size for --authority-publication-url (default: {DEFAULT_MAX_BYTES})",
    )
    parser.add_argument(
        "--authority-publication-key",
        metavar="KEY",
        help="the publication checkpoint public key the receiver pins (file path, hex, or -)",
    )
    parser.add_argument(
        "--authority-publication-log-id",
        metavar="LOG",
        help="the publication log id the receiver pins",
    )
    parser.add_argument(
        "--authorizer-key",
        metavar="KEY",
        help="public key of the authority's signer, for the authority block and the authority state: "
        "file path, hex, or -",
    )
    parser.add_argument(
        "--signer-key-id",
        metavar="SHA256",
        help="the key id the receipt's signature must name, when the caller knows which key should "
        "have signed",
    )
    parser.add_argument(
        "--status-evidence",
        metavar="PATH",
        help=f"a status source's own signed answer ({status_evidence.STATUS_RESPONSE_SCHEMA}), checked "
        "against the receipt instead of trusting the receipt's account of it",
    )
    parser.add_argument(
        "--status-evidence-key",
        metavar="KEY",
        help="public key of the status source's signer: file path, hex, or -. Without it the key id "
        "in the response must resolve through --keyring",
    )
    parser.add_argument(
        "--status-source",
        metavar="ID",
        help="the only status source this receiver accepts an answer from",
    )
    parser.add_argument(
        "--require-status-evidence",
        action="store_true",
        help="refuse to answer the authority question from the issuer's own status fields: without a "
        "signed status response the authority layer is INCONCLUSIVE",
    )
    parser.add_argument(
        "--keyring",
        metavar="PATH",
        help=f"the signers this receiver accepts, by key id ({authz.KEYRING_SCHEMA}); the key id is "
        "checked against the key it names",
    )
    parser.add_argument(
        "--policy-file",
        metavar="PATH",
        help=f"the policy this receiver applies to a /7 receipt ({authz.POLICY_SCHEMA}); the receipt "
        "names it by digest",
    )
    parser.add_argument(
        "--admission",
        metavar="PATH",
        help=f"this receiver's admission requirements ({authz.ADMISSION_SCHEMA}); without it the "
        "receiver_admission dimension is not_established",
    )
    parser.add_argument(
        "--max-delegation-depth",
        type=int,
        default=0,
        metavar="N",
        help="refuse a delegation chain longer than N links (default: the receiver policy's limit, "
        "then 8)",
    )
    parser.add_argument(
        "--require-authorized-execution",
        action="store_true",
        help="make the verdict answer the authorization question: INCONCLUSIVE unless every "
        "dimension is established, FAIL when one is contradicted",
    )
    parser.add_argument(
        "--canonical",
        metavar="PATH",
        help="print both canonical forms of a JSON file (NTI and RFC 8785) and exit; no verification",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    args = parser.parse_args(argv)

    if args.canonical:
        try:
            document = loads_strict(Path(args.canonical).read_text(encoding="utf-8"))
        except DuplicateKeyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_MALFORMED
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {args.canonical}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        nti_bytes = canonical_bytes(document)
        try:
            jcs_bytes = jcs.canonicalize(document)
        except jcs.NotJCS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_MALFORMED
        if args.as_json:
            print(json.dumps({
                "nti_canonical_hex": nti_bytes.hex(),
                "jcs_canonical_hex": jcs_bytes.hex(),
                "identical": nti_bytes == jcs_bytes,
                "nti_sha256": sha256_hex(nti_bytes),
                "jcs_sha256": sha256_hex(jcs_bytes),
            }))
        else:
            print(f"nti  {nti_bytes.hex()}")
            print(f"jcs  {jcs_bytes.hex()}")
            print("identical" if nti_bytes == jcs_bytes else "different: a signature over one is not a signature over the other")
        return EXIT_VERIFIED

    trust_store = None
    state = None
    try:
        if args.trust_store:
            trust_store = anchor_policy.load_json(
                args.trust_store, anchor_policy.TRUST_STORE_SCHEMA, "trust store"
            )
        if args.anchor_state:
            state = anchor_policy.load_json(
                args.anchor_state, anchor_policy.ANCHOR_STATE_SCHEMA, "anchor state"
            )
    except DuplicateKeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_MALFORMED
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.mode == anchor_policy.HIGH_ASSURANCE and trust_store is None:
        # Not parser.error: argparse exits 2, and 2 means INCONCLUSIVE here.
        print(
            "error: --mode high-assurance needs --trust-store: without an accepted-log policy "
            "nothing can be accepted",
            file=sys.stderr,
        )
        return EXIT_USAGE

    authorizer_key = _read_key(args.authorizer_key) if args.authorizer_key else None
    publication = None
    publication_key = (
        _read_key(args.authority_publication_key) if args.authority_publication_key else None
    )
    publication_error = None
    authority_state = None
    keys: dict[str, bytes] = {}
    identities: dict[str, str] = {}
    if args.keyring:
        keys, identities, keyring_problems = authz_v7.load_keyring(args.keyring)
        for problem in keyring_problems:
            print(f"note: {args.keyring}: {problem}", file=sys.stderr)
    if authorizer_key is not None and args.keyring is None:
        keys = {"sha256:" + authz.sha256_hex(authorizer_key): authorizer_key}
    elif authorizer_key is not None:
        keys.setdefault("sha256:" + authz.sha256_hex(authorizer_key), authorizer_key)

    verifier = lambda alg, key, sig_hex, body: _signature_ok(alg, key, sig_hex, body)
    status_response = None
    status_key = _read_key(args.status_evidence_key) if args.status_evidence_key else None
    accepted_status_versions = None
    if args.status_evidence:
        try:
            status_response = loads_strict(Path(args.status_evidence).read_text(encoding="utf-8"))
        except DuplicateKeyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_MALFORMED
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {args.status_evidence}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if isinstance(status_response, dict) and trust_store is not None:
            source = anchor_policy.accepted_status_source(trust_store, status_response.get("source_id"))
            if source is not None:
                accepted_status_versions = source.get("source_versions") or None
    authority_state = []
    for path in args.authority_state or ():
        try:
            loaded = authz.load_authority_state(path, verifier, authorizer_key, keys)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if not loaded.verified:
            # An unverified snapshot is not evidence, and treating it as if it
            # were would be the exact failure this file exists to avoid.
            print(f"note: authority state {path} is not verified: {loaded.why}", file=sys.stderr)
            continue
        authority_state.append(loaded)
    for url in args.authority_state_url or ():
        try:
            document = fetch_authority_state(
                url,
                timeout=args.authority_state_timeout,
                max_bytes=args.authority_state_max_bytes,
            )
        except InvalidAuthorityStateURL as exc:
            print(f"error: {url}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        except AuthorityStateLookupError as exc:
            # A live lookup that cannot be made is an evidence gap, not a
            # malformed invocation. The verifier must be allowed to say so.
            print(f"note: authority state URL {url} was not read: {exc}", file=sys.stderr)
            continue
        loaded = authz.load_authority_state_document(
            document, verifier, authorizer_key, keys, source=url
        )
        if not loaded.verified:
            print(f"note: authority state URL {url} is not verified: {loaded.why}", file=sys.stderr)
            continue
        authority_state.append(loaded)
    if not authority_state:
        authority_state = None
    application = None
    if args.revocation_application:
        application_key = (
            _read_key(args.revocation_application_key) if args.revocation_application_key else None
        )
        bound_to = None
        if isinstance(authority_state, list) and len(authority_state) == 1:
            bound_to = authority_state[0].document
        elif status_response is not None:
            bound_to = status_response
        application = revocation_applied.load_paths(
            args.revocation_application,
            verifier,
            keys,
            public_key=application_key,
            expected_verifier_id=args.revocation_verifier_id,
            status_record=bound_to,
            source=", ".join(args.revocation_application),
            require_reference=True,
        )
        if not application.verified:
            # Not fatal: a record that cannot carry the weight leaves the
            # ordering question open, and the report says so. Saying it on
            # stderr too keeps the exit code about the receipt.
            print(f"note: revocation application is not usable: {application.why}", file=sys.stderr)
    verifier_membership = None
    verifier_checkpoint = None
    if args.verifier_membership:
        try:
            document = loads_strict(Path(args.verifier_membership).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {args.verifier_membership}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        verifier_membership = ordering.load_membership(document)
        if verifier_membership.problems:
            for problem in verifier_membership.problems:
                print(f"note: {args.verifier_membership}: {problem}", file=sys.stderr)
    if args.verifier_checkpoint:
        try:
            verifier_checkpoint = loads_strict(Path(args.verifier_checkpoint).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {args.verifier_checkpoint}: {exc}", file=sys.stderr)
            return EXIT_USAGE
    if args.revocation_commit and application is not None:
        try:
            application_commit = loads_strict(Path(args.revocation_commit).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {args.revocation_commit}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        application.attach_commit(
            application_commit, verifier_membership, verifier, keys=keys
        )
        if not application.commit_ok:
            print(
                f"note: {args.revocation_commit}: {application.commit_why}",
                file=sys.stderr,
            )
    # The decision commit is bound inside the loop below: binding needs the
    # receipt whose decision it claims to commit, and the receipt is read after
    # the evidence that is independent of it.
    decision_commit_document = None
    if args.decision_commit:
        try:
            decision_commit_document = loads_strict(
                Path(args.decision_commit).read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as exc:
            print(f"error: {args.decision_commit}: {exc}", file=sys.stderr)
            return EXIT_USAGE
    if args.authority_publication:
        try:
            publication = loads_strict(Path(args.authority_publication).read_text(encoding="utf-8"))
        except DuplicateKeyError as exc:
            print(f"error: {args.authority_publication}: {exc}", file=sys.stderr)
            return EXIT_MALFORMED
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {args.authority_publication}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if not isinstance(publication, dict):
            print(f"error: {args.authority_publication}: publication is not an object", file=sys.stderr)
            return EXIT_USAGE
    if args.authority_publication_url:
        try:
            fetched = fetch_authority_state(
                args.authority_publication_url,
                timeout=args.authority_publication_timeout,
                max_bytes=args.authority_publication_max_bytes,
            )
        except InvalidAuthorityStateURL as exc:
            print(f"error: {args.authority_publication_url}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        except AuthorityStateLookupError as exc:
            publication_error = f"publication URL was not read: {exc}"
            print(
                f"note: authority publication URL {args.authority_publication_url} was not read: {exc}",
                file=sys.stderr,
            )
        else:
            publication = fetched
    if args.policy == authz.POLICY_INSTANT and not args.evaluate_at:
        print(
            "error: --policy authority-at-instant needs --evaluate-at: the instant is the whole "
            "question and this tool will not guess it",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if args.evaluate_at is not None and authz.parse_instant(args.evaluate_at) is None:
        # A malformed instant is the caller's mistake, not a gap in the
        # evidence. Reporting it as INCONCLUSIVE would tell a CI gate that the
        # receipt is missing something, which is a different and false claim.
        print(
            f"error: --evaluate-at {args.evaluate_at!r} is not an RFC 3339 instant with an offset",
            file=sys.stderr,
        )
        return EXIT_USAGE

    if args.public_key is None:
        parser.error("--public-key is required unless --canonical is given")
    if args.receipt and args.pair:
        parser.error("give --receipt or --pair, not both")
    if args.receipt or args.pair:
        if args.message or args.signature:
            parser.error("--receipt and --pair take the signature from the file; drop --signature and --message")
    else:
        if not args.signature:
            parser.error("--signature is required unless --receipt or --pair is given")
        if not args.message:
            parser.error("--message is required with --signature")

    pk = _read_key(args.public_key)


    policy_document = None
    if args.policy_file:
        policy_document, policy_problems = authz_v7.load_policy(args.policy_file)
        for problem in policy_problems:
            print(f"error: {args.policy_file}: {problem}", file=sys.stderr)
        if policy_document is None:
            return EXIT_USAGE

    admission_policy = None
    if args.admission:
        admission_policy, admission_problems = authz_v7.load_admission(args.admission)
        for problem in admission_problems:
            print(f"error: {args.admission}: {problem}", file=sys.stderr)
        if admission_policy is None:
            return EXIT_USAGE

    if args.receipt or args.pair:
        paths = args.pair or [args.receipt]
        receipts = []
        for path in paths:
            try:
                receipts.append(loads_strict(Path(path).read_text(encoding="utf-8")))
            except DuplicateKeyError as exc:
                if args.as_json:
                    print(json.dumps({
                        "error": "duplicate_key",
                        "key": exc.key,
                        "path": str(path),
                        "exit_code": EXIT_MALFORMED,
                    }))
                print(f"error: {path}: {exc}", file=sys.stderr)
                return EXIT_MALFORMED
            except (OSError, json.JSONDecodeError) as exc:
                print(f"error: {path}: {exc}", file=sys.stderr)
                return EXIT_USAGE

        bound = []
        for receipt in receipts:
            decision_commit, decision_problem = None, None
            if decision_commit_document is not None:
                decision_commit, decision_problem = revocation_applied.bind_decision(
                    decision_commit_document, receipt, verifier_membership, verifier, keys=keys
                )
                if decision_problem:
                    print(f"note: {args.decision_commit}: {decision_problem}", file=sys.stderr)
            bound.append((decision_commit, decision_problem))

        results = [
            (
                receipt,
                check_receipt(
                    receipt,
                    pk,
                    args.profile,
                    args.max_status_age,
                    mode=args.mode,
                    trust_store=trust_store,
                    state=state,
                    expected_payload_hash=args.expected_payload_hash,
                    policy=args.policy,
                    evaluate_at=args.evaluate_at,
                    authority_state=authority_state,
                    authorizer_key=authorizer_key,
                    signer_key_id=args.signer_key_id,
                    require_authorized_execution=args.require_authorized_execution,
                    keys=keys,
                    policy_document=policy_document,
                    admission_policy=admission_policy,
                    max_depth=args.max_delegation_depth,
                    identities=identities,
                    publication=publication,
                    publication_key=publication_key,
                    publication_log_id=args.authority_publication_log_id,
                    require_append_only=args.require_append_only_revocation,
                    publication_error=publication_error,
                    status_response=status_response,
                    status_key=status_key,
                    status_source=args.status_source,
                    accepted_status_versions=accepted_status_versions,
                    require_status_response=args.require_status_evidence,
                    revocation_application=application,
                    decision_commit=bound[position][0],
                    decision_problem=bound[position][1],
                    verifier_membership=verifier_membership,
                    verifier_checkpoint=verifier_checkpoint,
                    verifier_keys=keys,
                    require_verifier_ordering=args.require_verifier_ordering,
                ),
            )
            for position, receipt in enumerate(receipts)
        ]

        if args.pair:
            (receipt_a, a), (receipt_b, b) = results
            log_a = (receipt_a.get("receiver_observation") or {}).get("log_id")
            log_b = (receipt_b.get("receiver_observation") or {}).get("log_id")
            same_log = log_a is not None and log_a == log_b
            contrast = {"A": a.final, "B": b.final, "distinguished": a.final != b.final}
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "shared_log_id": log_a if same_log else None,
                            "log_matches": same_log,
                            "cases": {
                                name: {
                                    "receipt_id": receipt.get("receipt_id"),
                                    "integrity_verdict": checks.integrity,
                                    "authority_verdict": checks.authority,
                                    "final_verdict": checks.final,
                                    "integrity": {
                                        "failures": checks.integrity_failures,
                                        "undecidable": checks.integrity_undecidable,
                                    },
                                    "authority": {
                                        "failures": checks.authority_failures,
                                        "undecidable": checks.authority_undecidable,
                                    },
                                }
                                for name, (receipt, checks) in (
                                    ("A", (receipt_a, a)),
                                    ("B", (receipt_b, b)),
                                )
                            },
                            "contrast": contrast,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(f"receiver log: {log_a}  (shared: {same_log})")
                for name, checks in (("A", a), ("B", b)):
                    print(
                        f"  case {name}: {checks.final} "
                        f"(integrity {checks.integrity}, authority {checks.authority})"
                    )
                    for item in checks.failures:
                        print(f"    FAIL {item}")
                    for item in checks.undecidable:
                        print(f"    ?    {item}")
                print(f"  distinguished: {contrast['distinguished']}")
                print(
                    "NOT-AN-AUTHORITY-CLAIM: arrival alone is reported; neither case establishes "
                    "whether the action was permitted."
                )
            if FAIL in (a.final, b.final):
                return EXIT_REJECTED
            if INCONCLUSIVE in (a.final, b.final):
                return EXIT_INCONCLUSIVE
            return EXIT_VERIFIED

        receipt, checks = results[0]
        binding = (
            operator_binding(receipt)
            if receipt.get("schema") == V4 or receipt.get("profile") in WIMSE_PROFILES
            else None
        )
        return report(receipt, checks, args.as_json, binding, args.expected_payload_hash)

    if args.alg not in ALGS:
        print(f"unknown algorithm {args.alg!r}; known: {', '.join(ALGS)}", file=sys.stderr)
        return EXIT_USAGE

    sig = _read(args.signature, "signature")
    message = _read(args.message, "message")
    try:
        ok = bool(ALGS[args.alg][0].verify(pk, message, sig))
    except Exception:
        ok = False
    detail = _diagnose(args.alg, pk, sig, ok)
    if args.as_json:
        print(json.dumps({
            "algorithm": args.alg,
            "verified": ok,
            "evidence_verdict": PASS if ok else FAIL,
            "public_key_bytes": len(pk),
            "signature_bytes": len(sig),
            "message_bytes": len(message),
            "detail": detail,
        }))
    else:
        print(("PASS " if ok else "FAIL ") + detail)
    return EXIT_VERIFIED if ok else EXIT_REJECTED


if __name__ == "__main__":
    sys.exit(main())
