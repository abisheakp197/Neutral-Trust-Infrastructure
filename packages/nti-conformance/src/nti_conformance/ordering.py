"""Authenticated event ordering for one logical verifier.

A verifier that applies a revocation and a verifier that answers an
authorization question are the same party, so which came first is a fact about
that party's own committed history. Nothing outside the verifier can establish
it: the authority's `revoked_at` is a claim about the authority's intention, a
receipt's `issued_at` is a claim by whoever wrote the receipt, and comparing two
claims made by two other parties says nothing about what this verifier had done.

This module carries the missing fact. A logical verifier is a set of replicas
that commit events to one order; a commit is only usable as evidence when a
quorum of those replicas have signed the same position for the same entry. The
proof a receiver holds is `nti.verifier.commit/1`:

    entry          the event: what happened, to which record, at which position
    entry_digest   sha256 over the canonical entry, so the entry cannot be edited
    acks           one signature per replica over the same position statement
    quorum         how many distinct replicas the membership requires
    root/tree_size the log's Merkle head at that size, so a checkpoint can
                   anchor the entry later
    anchor         optional inclusion proof into a signed checkpoint

What a commit establishes, assuming the membership is honest and the replica
keys are the ones the receiver configured:

* that at least `quorum.required` distinct members signed this exact entry at
  this exact position under this membership and epoch;
* therefore that no honest member had already signed a different entry at the
  same position, because a member refuses to do that (`verifier_log` persists
  what it signed).

What it does not establish:

* that the replicas were honest -- this is a crash-fault design, not Byzantine;
* that the replicas are independent operators, which is a membership question;
* that the event describes the real world;
* that the entry is in the *same* history as some other entry. That comes from
  being in one log: same logical verifier, same epoch, contiguous positions. Two
  positions in different epochs are not ordered by this module at all, and the
  answer is `order_unavailable` rather than a guess about which epoch is newer.

The ordering rule itself is three lines of arithmetic on positions, and the
whole difficulty is in refusing to answer when the arithmetic is not available.
`order()` therefore returns an `Order` with a reason whenever it cannot decide,
and never falls back to a clock.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .canonical import canonical_bytes, key_id, merkle_root, verify_inclusion

MEMBERSHIP = "nti.verifier.membership/1"
ENTRY = "nti.verifier.log-entry/1"
COMMIT = "nti.verifier.commit/1"
CHECKPOINT = "nti.verifier.checkpoint/1"

ALG = "ML-DSA-87"

# The event kinds this build commits. A kind is not a schema: the record the
# event refers to carries its own schema and digest, and the kind only says
# which question the position answers.
KIND_REVOCATION_APPLIED = "revocation.applied"
KIND_AUTHORIZATION_DECISION = "authorization.decision"
KIND_AUTHORITY_STATE_APPLIED = "authority.state.applied"
# The moment the verifier accepted a revocation for processing. It is a separate
# event from the application because a verifier can hold a withdrawal it has not
# yet acted on, and only the pair says how long it held it.
KIND_REVOCATION_RECEIVED = "revocation.received"
KINDS = (
    KIND_REVOCATION_APPLIED,
    KIND_AUTHORIZATION_DECISION,
    KIND_AUTHORITY_STATE_APPLIED,
    KIND_REVOCATION_RECEIVED,
)

# Outcomes of comparing two committed positions.
ORDER_BEFORE = "ordered_before"
ORDER_AFTER = "ordered_after"
# Two authentic commits place different entries at one position: one of the
# replicas (or the membership) is inconsistent. The positions cannot order
# anything.
ORDER_CONFLICTING = "order_conflicting"
# No answer: missing proof, invalid proof, different verifier, different epoch.
ORDER_UNAVAILABLE = "order_unavailable"

ORDERS = (ORDER_BEFORE, ORDER_AFTER, ORDER_CONFLICTING, ORDER_UNAVAILABLE)

# Reasons carried next to ORDER_UNAVAILABLE / ORDER_CONFLICTING, so a receiver
# policy can tell "the evidence is missing" from "the evidence is wrong".
REASON_MISSING = "commit_missing"
REASON_INVALID = "commit_invalid"
REASON_QUORUM = "quorum_unavailable"
REASON_DUPLICATE_REPLICA = "duplicate_replica_ack"
REASON_UNKNOWN_REPLICA = "unknown_replica"
REASON_WRONG_VERIFIER = "different_logical_verifier"
REASON_WRONG_MEMBERSHIP = "membership_mismatch"
REASON_CROSS_EPOCH = "cross_epoch"
REASON_CONFLICTING = "conflicting_entries_at_one_position"
REASON_SAME_EVENT = "same_event_both_sides"
REASON_CHECKPOINT = "checkpoint_invalid"
REASON_ANCHOR = "anchor_invalid"
REASON_STALE = "commit_stale_against_checkpoint"
REASON_SEQUENCE = "sequence_mismatch"
REASON_HISTORY = "history_does_not_chain"
REASON_MALFORMED = "commit_malformed"

ZERO_HASH = "0" * 64
_HEX = set("0123456789abcdef")


def _is_hex(value, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and set(value) <= _HEX


def _is_digest(value) -> bool:
    return isinstance(value, str) and value.startswith("sha256:") and _is_hex(value[7:], 64)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def digest_of(document: dict) -> str:
    """sha256 over the canonical body: the identifier a document is cited by."""
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


# --- membership -------------------------------------------------------------


@dataclass
class Membership:
    """The replica set a receiver is willing to believe, and how many it needs.

    This is trust material, supplied by the receiver. A producer's copy of the
    membership is a claim: if the digests differ, the commit was made by a
    replica set this receiver does not recognise and nothing is ordered.
    """

    logical_verifier_id: str
    configuration_version: int
    required: int
    total: int
    replicas: dict[str, str]  # replica_id -> key_id
    digest: str
    problems: list[str] = field(default_factory=list)

    def keys_by_id(self) -> dict[str, str]:
        return dict(self.replicas)


def load_membership(document) -> Membership:
    problems: list[str] = []
    if not isinstance(document, dict):
        return Membership("", 0, 0, 0, {}, "", ["membership is not an object"])
    if document.get("schema") != MEMBERSHIP:
        problems.append(f"schema is {document.get('schema')!r}, expected {MEMBERSHIP!r}")
    logical = document.get("logical_verifier_id")
    if not isinstance(logical, str) or not logical.strip():
        problems.append("logical_verifier_id is absent")
        logical = ""
    version = document.get("configuration_version")
    if not _is_int(version) or version < 1:
        problems.append("configuration_version must be a positive integer")
        version = 0
    quorum = document.get("quorum") if isinstance(document.get("quorum"), dict) else {}
    required = quorum.get("required")
    of = quorum.get("of")
    replicas: dict[str, str] = {}
    listed = document.get("replicas")
    if not isinstance(listed, list) or not listed:
        problems.append("replicas must be a non-empty list")
        listed = []
    for item in listed:
        if not isinstance(item, dict):
            problems.append("a replica entry is not an object")
            continue
        replica_id = item.get("replica_id")
        replica_key = item.get("key_id")
        if not isinstance(replica_id, str) or not replica_id.strip():
            problems.append("a replica entry has no replica_id")
            continue
        if not _is_digest(replica_key):
            problems.append(f"replica {replica_id!r} has no sha256: key_id")
            continue
        if replica_id in replicas:
            problems.append(f"replica {replica_id!r} is listed twice")
            continue
        replicas[replica_id] = replica_key
    if not _is_int(required) or required < 1:
        problems.append("quorum.required must be a positive integer")
        required = 0
    if not _is_int(of) or of != len(replicas):
        problems.append(f"quorum.of must equal the number of replicas ({len(replicas)})")
    if _is_int(required) and required > len(replicas):
        problems.append("quorum.required exceeds the number of replicas")
    body = {
        "schema": MEMBERSHIP,
        "logical_verifier_id": logical,
        "configuration_version": version,
        "quorum": {"required": required, "of": len(replicas)},
        "replicas": [{"replica_id": rid, "key_id": replicas[rid]} for rid in sorted(replicas)],
    }
    return Membership(
        logical_verifier_id=logical,
        configuration_version=version,
        required=required,
        total=len(replicas),
        replicas=replicas,
        digest="sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest(),
        problems=problems,
    )


def membership_document(
    logical_verifier_id: str, replicas: dict[str, str], required: int, version: int = 1
) -> dict:
    """The unsigned membership document, in the shape `load_membership` reads."""
    return {
        "schema": MEMBERSHIP,
        "logical_verifier_id": logical_verifier_id,
        "configuration_version": version,
        "quorum": {"required": required, "of": len(replicas)},
        "replicas": [{"replica_id": rid, "key_id": replicas[rid]} for rid in sorted(replicas)],
    }


# --- entries and the statements replicas sign -------------------------------


def entry_body(entry: dict) -> bytes:
    return canonical_bytes(
        {
            "schema": entry.get("schema"),
            "logical_verifier_id": entry.get("logical_verifier_id"),
            "epoch": entry.get("epoch"),
            "sequence": entry.get("sequence"),
            "event_id": entry.get("event_id"),
            "kind": entry.get("kind"),
            "record_digest": entry.get("record_digest"),
            "subject_digest": entry.get("subject_digest"),
            "recorded_at": entry.get("recorded_at"),
            "prev_hash": entry.get("prev_hash"),
        }
    )


def entry_digest(entry: dict) -> str:
    """sha256 over the canonical entry. What a replica signs and what a chain links."""
    return "sha256:" + hashlib.sha256(entry_body(entry)).hexdigest()


def commit_statement(
    *,
    logical_verifier_id: str,
    membership_digest: str,
    epoch: int,
    sequence: int,
    event_id: str,
    entry_digest_hex: str,
    root: str,
    tree_size: int,
) -> bytes:
    """What one replica asserts when it acks a commit.

    Every field that a reader will rely on is inside the statement, so an ack
    cannot be lifted onto another entry, another position, another epoch, another
    membership, or another tree head.
    """
    return canonical_bytes(
        {
            "purpose": COMMIT,
            "logical_verifier_id": logical_verifier_id,
            "membership_digest": membership_digest,
            "epoch": epoch,
            "sequence": sequence,
            "event_id": event_id,
            "entry_digest": entry_digest_hex,
            "root": root,
            "tree_size": tree_size,
        }
    )


def checkpoint_statement(checkpoint: dict) -> bytes:
    return canonical_bytes(
        {
            "purpose": CHECKPOINT,
            "logical_verifier_id": checkpoint.get("logical_verifier_id"),
            "membership_digest": checkpoint.get("membership_digest"),
            "epoch": checkpoint.get("epoch"),
            "sequence": checkpoint.get("sequence"),
            "root": checkpoint.get("root"),
            "tree_size": checkpoint.get("tree_size"),
            "previous_checkpoint_digest": checkpoint.get("previous_checkpoint_digest"),
        }
    )


def checkpoint_digest(checkpoint: dict) -> str:
    """The digest a later checkpoint cites as its predecessor.

    Taken over the body without the acks, so the same head is cited the same way
    whether it was signed by two replicas or three, and a chain cannot be
    rewritten by re-collecting signatures.
    """
    body = {
        key: checkpoint.get(key)
        for key in (
            "schema",
            "logical_verifier_id",
            "membership_digest",
            "epoch",
            "sequence",
            "root",
            "tree_size",
            "previous_checkpoint_digest",
        )
    }
    return "sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest()


# --- verification -----------------------------------------------------------


@dataclass
class AckCheck:
    signers: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def _check_acks(
    statements: bytes,
    acks,
    membership: Membership,
    verify,
    *,
    keys: dict[str, bytes] | None,
) -> AckCheck:
    """Distinct recognised replicas, each with a signature over `statements`."""
    result = AckCheck()
    if not isinstance(acks, list) or not acks:
        result.problems.append("no replica acked this document")
        result.reasons.append(REASON_QUORUM)
        return result
    seen: set[str] = set()
    for ack in acks:
        if not isinstance(ack, dict):
            result.problems.append("an ack is not an object")
            result.reasons.append(REASON_INVALID)
            continue
        replica_id = ack.get("replica_id")
        if not isinstance(replica_id, str) or replica_id not in membership.replicas:
            result.problems.append(f"ack names {replica_id!r}, which is not in this membership")
            result.reasons.append(REASON_UNKNOWN_REPLICA)
            continue
        if replica_id in seen:
            # A replica counted twice would let one host stand in for a quorum.
            result.problems.append(f"replica {replica_id!r} acked twice")
            result.reasons.append(REASON_DUPLICATE_REPLICA)
            continue
        seen.add(replica_id)
        signature = ack.get("signature") if isinstance(ack.get("signature"), dict) else {}
        if signature.get("alg") != ALG:
            result.problems.append(f"{replica_id}: signature.alg is not {ALG}")
            result.reasons.append(REASON_INVALID)
            continue
        expected_key_id = membership.replicas[replica_id]
        if signature.get("key_id") != expected_key_id:
            result.problems.append(
                f"{replica_id}: signature.key_id is {signature.get('key_id')!r} and the membership "
                f"pins {expected_key_id!r}"
            )
            result.reasons.append(REASON_INVALID)
            continue
        public_key = (keys or {}).get(expected_key_id)
        if public_key is None:
            result.problems.append(f"{replica_id}: no public key was supplied for {expected_key_id}")
            result.reasons.append(REASON_INVALID)
            continue
        if key_id(public_key) != expected_key_id:
            result.problems.append(f"{replica_id}: the supplied key is not the one the membership pins")
            result.reasons.append(REASON_INVALID)
            continue
        value = signature.get("value")
        if not isinstance(value, str):
            result.problems.append(f"{replica_id}: signature.value is absent")
            result.reasons.append(REASON_INVALID)
            continue
        try:
            bytes.fromhex(value)
        except ValueError:
            result.problems.append(f"{replica_id}: signature.value is not hex")
            result.reasons.append(REASON_INVALID)
            continue
        if not verify(ALG, public_key, value, statements):
            result.problems.append(f"{replica_id}: signature does not verify over the statement")
            result.reasons.append(REASON_INVALID)
            continue
        result.signers.append(replica_id)
    return result


@dataclass
class Checked:
    """A document that has been verified against one membership, or why not."""

    document: dict | None = None
    ok: bool = False
    reasons: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    signers: list[str] = field(default_factory=list)
    epoch: int | None = None
    sequence: int | None = None
    entry_digest: str | None = None
    root: str | None = None
    tree_size: int | None = None

    def why(self) -> str:
        return "; ".join(self.problems) if self.problems else "verified"


def check_commit(commit, membership: Membership, verify, *, keys=None) -> Checked:
    """Verify one `nti.verifier.commit/1` against one membership.

    Structural problems, a quorum short of the requirement, a signature that does
    not verify, a position that does not match the entry it carries, and a
    membership digest that names another replica set all end the same way: the
    commit is not usable, and `reasons` says which condition failed.
    """
    if commit is None:
        return Checked(reasons=[REASON_MISSING], problems=["no commit proof was supplied"])
    if not isinstance(commit, dict):
        return Checked(reasons=[REASON_MALFORMED], problems=["the commit proof is not an object"])
    result = Checked()
    if not membership.problems:
        pass
    else:
        result.problems.extend(membership.problems)
        result.reasons.append(REASON_WRONG_MEMBERSHIP)
    if commit.get("schema") != COMMIT:
        result.problems.append(f"schema is {commit.get('schema')!r}, expected {COMMIT!r}")
        result.reasons.append(REASON_MALFORMED)
    if commit.get("logical_verifier_id") != membership.logical_verifier_id:
        result.problems.append(
            f"logical_verifier_id is {commit.get('logical_verifier_id')!r} and this receiver "
            f"recognises {membership.logical_verifier_id!r}"
        )
        result.reasons.append(REASON_WRONG_VERIFIER)
    if commit.get("membership_digest") != membership.digest:
        result.problems.append(
            f"membership_digest is {commit.get('membership_digest')!r} and the supplied membership "
            f"hashes to {membership.digest!r}"
        )
        result.reasons.append(REASON_WRONG_MEMBERSHIP)
    entry = commit.get("entry") if isinstance(commit.get("entry"), dict) else None
    if entry is None:
        result.problems.append("entry is absent or not an object")
        result.reasons.append(REASON_MALFORMED)
        return result
    if entry.get("schema") != ENTRY:
        result.problems.append(f"entry.schema is {entry.get('schema')!r}, expected {ENTRY!r}")
        result.reasons.append(REASON_MALFORMED)
    if entry.get("logical_verifier_id") != membership.logical_verifier_id:
        result.problems.append("entry.logical_verifier_id differs from the commit's")
        result.reasons.append(REASON_WRONG_VERIFIER)
    epoch = entry.get("epoch")
    sequence = entry.get("sequence")
    if not _is_int(epoch) or epoch < 1:
        result.problems.append("entry.epoch must be a positive integer")
        result.reasons.append(REASON_MALFORMED)
        epoch = None
    if not _is_int(sequence) or sequence < 1:
        result.problems.append("entry.sequence must be a positive integer")
        result.reasons.append(REASON_MALFORMED)
        sequence = None
    kind = entry.get("kind")
    if kind not in KINDS:
        result.problems.append(f"entry.kind {kind!r} is not one of {list(KINDS)}")
        result.reasons.append(REASON_MALFORMED)
    for name in ("event_id",):
        value = entry.get(name)
        if not isinstance(value, str) or not value.strip():
            result.problems.append(f"entry.{name} is absent")
            result.reasons.append(REASON_MALFORMED)
    for name in ("record_digest", "subject_digest"):
        if not _is_digest(entry.get(name)):
            result.problems.append(f"entry.{name} is not a sha256: digest")
            result.reasons.append(REASON_MALFORMED)
    prev = entry.get("prev_hash")
    if not _is_hex(prev, 64):
        result.problems.append("entry.prev_hash is not a hex digest")
        result.reasons.append(REASON_MALFORMED)
    computed = entry_digest(entry) if entry.get("schema") == ENTRY else None
    if computed is not None and commit.get("entry_digest") != computed:
        result.problems.append(
            f"entry_digest is {commit.get('entry_digest')!r} and the entry hashes to {computed!r}"
        )
        result.reasons.append(REASON_INVALID)
    root = commit.get("root")
    tree_size = commit.get("tree_size")
    if not _is_hex(root, 64):
        result.problems.append("root is not a hex digest")
        result.reasons.append(REASON_MALFORMED)
    if not _is_int(tree_size) or tree_size < 1:
        result.problems.append("tree_size must be a positive integer")
        result.reasons.append(REASON_MALFORMED)
    elif _is_int(sequence) and tree_size < sequence:
        result.problems.append(
            f"tree_size {tree_size} is smaller than the entry's position {sequence}: the entry "
            "cannot be in the tree it names"
        )
        result.reasons.append(REASON_INVALID)
    quorum = commit.get("quorum") if isinstance(commit.get("quorum"), dict) else {}
    if quorum.get("required") != membership.required or quorum.get("of") != membership.total:
        result.problems.append(
            f"quorum is {quorum!r} and the membership states "
            f"{membership.required!r} of {membership.total!r}"
        )
        result.reasons.append(REASON_QUORUM)
    statement = None
    if computed is not None and _is_hex(root, 64) and _is_int(tree_size) and _is_int(epoch) and _is_int(sequence):
        statement = commit_statement(
            logical_verifier_id=entry.get("logical_verifier_id"),
            membership_digest=commit.get("membership_digest"),
            epoch=epoch,
            sequence=sequence,
            event_id=entry.get("event_id"),
            entry_digest_hex=computed,
            root=root,
            tree_size=tree_size,
        )
    if statement is not None:
        acked = _check_acks(statement, commit.get("acks"), membership, verify, keys=keys)
        result.problems.extend(acked.problems)
        result.reasons.extend(acked.reasons)
        result.signers = acked.signers
        if len(acked.signers) < membership.required:
            result.problems.append(
                f"{len(acked.signers)} distinct replica signature(s) verify and the membership "
                f"requires {membership.required}"
            )
            result.reasons.append(REASON_QUORUM)
    result.document = commit
    result.epoch = epoch
    result.sequence = sequence
    result.entry_digest = computed
    result.root = root
    result.tree_size = tree_size
    result.ok = not result.problems
    return result


def check_checkpoint(checkpoint, membership: Membership, verify, *, keys=None) -> Checked:
    """Verify a `nti.verifier.checkpoint/1` against the same membership."""
    if checkpoint is None:
        return Checked(reasons=[REASON_MISSING], problems=["no checkpoint was supplied"])
    if not isinstance(checkpoint, dict):
        return Checked(reasons=[REASON_MALFORMED], problems=["the checkpoint is not an object"])
    result = Checked(document=checkpoint)
    if checkpoint.get("schema") != CHECKPOINT:
        result.problems.append(f"schema is {checkpoint.get('schema')!r}, expected {CHECKPOINT!r}")
        result.reasons.append(REASON_MALFORMED)
    if checkpoint.get("logical_verifier_id") != membership.logical_verifier_id:
        result.problems.append("the checkpoint names another logical verifier")
        result.reasons.append(REASON_WRONG_VERIFIER)
    if checkpoint.get("membership_digest") != membership.digest:
        result.problems.append("the checkpoint was signed under another membership")
        result.reasons.append(REASON_WRONG_MEMBERSHIP)
    epoch, sequence = checkpoint.get("epoch"), checkpoint.get("sequence")
    root, tree_size = checkpoint.get("root"), checkpoint.get("tree_size")
    if not _is_int(epoch) or epoch < 1:
        result.problems.append("epoch must be a positive integer")
        result.reasons.append(REASON_MALFORMED)
    if not _is_int(sequence) or sequence < 1:
        result.problems.append("sequence must be a positive integer")
        result.reasons.append(REASON_MALFORMED)
    if not _is_hex(root, 64):
        result.problems.append("root is not a hex digest")
        result.reasons.append(REASON_MALFORMED)
    if not _is_int(tree_size) or tree_size < 1:
        result.problems.append("tree_size must be a positive integer")
        result.reasons.append(REASON_MALFORMED)
    if _is_int(sequence) and _is_int(tree_size) and tree_size < sequence:
        result.problems.append("tree_size is smaller than the checkpoint's sequence")
        result.reasons.append(REASON_INVALID)
    if result.problems:
        return result
    acked = _check_acks(checkpoint_statement(checkpoint), checkpoint.get("acks"), membership, verify, keys=keys)
    result.problems.extend(acked.problems)
    result.reasons.extend(acked.reasons)
    result.signers = acked.signers
    if len(acked.signers) < membership.required:
        result.problems.append(
            f"{len(acked.signers)} distinct replica signature(s) verify and the membership requires "
            f"{membership.required}"
        )
        result.reasons.append(REASON_QUORUM)
    result.epoch, result.sequence = epoch, sequence
    result.root, result.tree_size = root, tree_size
    result.entry_digest = None
    result.ok = not result.problems
    return result


def check_anchor(commit: dict, checkpoint: dict, checked_checkpoint: Checked) -> list[str]:
    """Whether `commit`'s entry is inside the checkpoint's tree.

    Optional, and worth having: a quorum attests a position in *a* log, and an
    inclusion proof into a checkpoint attests that the position is in the log the
    receiver has been tracking. Without it, a whole history can be swapped for
    another history with the same membership.
    """
    anchor = commit.get("anchor") if isinstance(commit.get("anchor"), dict) else None
    if anchor is None:
        return []
    problems: list[str] = []
    if not checked_checkpoint.ok:
        return ["an anchor was supplied and the checkpoint it cites does not verify"]
    if anchor.get("checkpoint_digest") != checkpoint_digest(checkpoint):
        problems.append("anchor.checkpoint_digest does not name the checkpoint in hand")
    if anchor.get("tree_size") != checkpoint.get("tree_size"):
        problems.append("anchor.tree_size differs from the checkpoint's")
    if anchor.get("root") != checkpoint.get("root"):
        problems.append("anchor.root differs from the checkpoint's")
    entry = commit.get("entry") if isinstance(commit.get("entry"), dict) else {}
    sequence = entry.get("sequence")
    digest = commit.get("entry_digest")
    path = anchor.get("path")
    if not _is_int(sequence) or not isinstance(digest, str):
        return problems + ["the commit carries no usable position to check against the anchor"]
    if not verify_inclusion(
        digest[7:], sequence - 1, checkpoint.get("tree_size"), path or [], checkpoint.get("root")
    ):
        problems.append("the inclusion path does not rebuild the checkpoint's root from this entry")
    return problems


# --- ordering ---------------------------------------------------------------


@dataclass
class Order:
    state: str
    reason: str | None
    basis: str
    evidence: list[str] = field(default_factory=list)

    @property
    def decided(self) -> bool:
        return self.state in (ORDER_BEFORE, ORDER_AFTER)


def order(
    earlier_candidate,
    later_candidate,
    membership: Membership,
    verify,
    *,
    keys: dict[str, bytes] | None = None,
    checkpoint=None,
) -> Order:
    """Which of two committed events happened first, or why that is unanswered.

    The arguments are named by position, not by hope: `earlier_candidate` is the
    event that must have come first for the caller's question to be answered one
    way (a revocation that was applied before a decision), `later_candidate` the
    other. The return value says which one the log puts first.
    """
    first = check_commit(earlier_candidate, membership, verify, keys=keys)
    second = check_commit(later_candidate, membership, verify, keys=keys)
    checked_checkpoint = (
        check_checkpoint(checkpoint, membership, verify, keys=keys) if checkpoint is not None else None
    )
    evidence: list[str] = []
    if first.sequence is not None and first.epoch is not None:
        evidence.append(f"a=epoch{first.epoch}/seq{first.sequence}")
    if second.sequence is not None and second.epoch is not None:
        evidence.append(f"b=epoch{second.epoch}/seq{second.sequence}")

    if not first.ok or not second.ok:
        reasons = list(dict.fromkeys(first.reasons + second.reasons))
        problems = first.problems + second.problems
        if not reasons:
            reasons = [REASON_INVALID]
        state = ORDER_UNAVAILABLE
        return Order(
            state=state,
            reason=reasons[0],
            basis="the ordering evidence is not usable: " + "; ".join(problems),
            evidence=evidence + [f"reasons={','.join(reasons)}"],
        )

    if checked_checkpoint is not None and not checked_checkpoint.ok:
        return Order(
            state=ORDER_UNAVAILABLE,
            reason=REASON_CHECKPOINT,
            basis="the checkpoint that should anchor these commits does not verify: "
            + checked_checkpoint.why(),
            evidence=evidence,
        )

    if first.document.get("logical_verifier_id") != second.document.get("logical_verifier_id"):
        return Order(
            state=ORDER_UNAVAILABLE,
            reason=REASON_WRONG_VERIFIER,
            basis=(
                "the two events were committed by different logical verifiers, whose positions are "
                "not comparable: a verifier only orders its own history"
            ),
            evidence=evidence,
        )

    if checked_checkpoint is not None:
        for label, side in (("a", first), ("b", second)):
            anchor_problems = check_anchor(side.document, checkpoint, checked_checkpoint)
            if anchor_problems:
                return Order(
                    state=ORDER_UNAVAILABLE,
                    reason=REASON_ANCHOR,
                    basis=f"commit {label} is not anchored in the checkpoint: " + "; ".join(anchor_problems),
                    evidence=evidence,
                )
            if side.epoch == checked_checkpoint.epoch and side.tree_size < checked_checkpoint.tree_size:
                # A commit shorter than a checkpoint the receiver already holds is
                # a position from before that checkpoint. That is legitimate, and
                # it is also exactly what a rolled-back history looks like, so the
                # inclusion proof above is what separates the two: if it verified,
                # the entry is in the checkpoint's tree and the position stands.
                evidence.append(f"{label}_predates_checkpoint")

    if first.epoch != second.epoch:
        return Order(
            state=ORDER_UNAVAILABLE,
            reason=REASON_CROSS_EPOCH,
            basis=(
                f"the events were committed in different epochs ({first.epoch} and {second.epoch}); "
                "positions in different epochs are not comparable without a checkpoint that spans "
                "the boundary, and none was supplied"
            ),
            evidence=evidence,
        )

    if first.sequence == second.sequence:
        if first.entry_digest == second.entry_digest:
            return Order(
                state=ORDER_UNAVAILABLE,
                reason=REASON_SAME_EVENT,
                basis="both sides name the same committed event, so no order between them exists",
                evidence=evidence,
            )
        return Order(
            state=ORDER_CONFLICTING,
            reason=REASON_CONFLICTING,
            basis=(
                f"one position (epoch {first.epoch}, sequence {first.sequence}) carries two different "
                "entries with authentic quorum signatures; the log forked at that position"
            ),
            evidence=evidence + [f"a={first.entry_digest}", f"b={second.entry_digest}"],
        )

    if second.sequence == first.sequence + 1:
        chained = second.document["entry"].get("prev_hash") == (first.entry_digest or "")[7:]
        if not chained:
            return Order(
                state=ORDER_UNAVAILABLE,
                reason=REASON_HISTORY,
                basis=(
                    f"the two entries sit at adjacent positions {first.sequence} and "
                    f"{second.sequence} and the later one does not chain to the earlier: they belong "
                    "to different histories with the same membership and epoch"
                ),
                evidence=evidence
                + [
                    f"b.prev_hash={second.document['entry'].get('prev_hash')}",
                    f"a.entry_digest={first.entry_digest}",
                ],
            )

    if first.sequence < second.sequence:
        return Order(
            state=ORDER_BEFORE,
            reason=None,
            basis=(
                f"the log places a at epoch {first.epoch} sequence {first.sequence} and b at sequence "
                f"{second.sequence}, so a precedes b in the one order this verifier committed"
            ),
            evidence=evidence,
        )
    return Order(
        state=ORDER_AFTER,
        reason=None,
        basis=(
            f"the log places a at sequence {first.sequence} and b at sequence {second.sequence}, so a "
            "follows b: the decision was committed first"
        ),
        evidence=evidence,
    )
