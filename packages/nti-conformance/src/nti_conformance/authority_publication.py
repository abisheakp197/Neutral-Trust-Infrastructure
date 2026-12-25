"""Append-only publication evidence for authority-state statements.

A single signed ``nti.authority-state/1`` statement can say what its author
believed when it was issued. It cannot prove that a later revocation was not
published after it. This module verifies the narrower claim a publication record
can support:

* a signed checkpoint names a log, a tree size, a Merkle root and an issue time;
* every entry in the supplied log snapshot is a signed authority-state statement;
* a statement the receiver needs is inside that tree;
* when a previous signed checkpoint is supplied, the first entries are the
  previous tree, so the supplied history is append-only at the checkpoint level.

This is not a completeness proof. A publisher that signs two inconsistent
histories can still equivocate, and a log snapshot does not prove that no
statement exists outside it. The implementation therefore keeps absence
``not_established``; it only establishes a later revocation when the record
actually contains a bound statement recording one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .authorization import (
    AuthorityState,
    _fmt,
    load_authority_state_document,
    parse_instant,
)
from .canonical import canonical_bytes, merkle_root, sha256_hex

PUBLICATION_SCHEMA = "nti.authority-publication/1"
MAX_PUBLICATION_ENTRIES = 4096


@dataclass
class PublicationEvidence:
    """What a publication record proves, and what it deliberately does not."""

    supplied: int = 0
    verified: bool = False
    log_id: str | None = None
    publisher_key_id: str | None = None
    checkpoint_issued_at: str | None = None
    tree_size: int | None = None
    previous_tree_size: int | None = None
    append_only: bool = False
    statement: AuthorityState | None = None
    statement_issued_at: str | None = None
    statement_revoked_at: str | None = None
    reason: str = "no append-only publication evidence was supplied"
    not_evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "supplied": bool(self.supplied),
            "verified": self.verified,
            "log_id": self.log_id,
            "publisher_key_id": self.publisher_key_id,
            "checkpoint_issued_at": self.checkpoint_issued_at,
            "tree_size": self.tree_size,
            "previous_tree_size": self.previous_tree_size,
            "append_only": self.append_only,
            "statement_issued_at": self.statement_issued_at,
            "statement_revoked_at": self.statement_revoked_at,
            "reason": self.reason,
            "not_evidence": self.not_evidence,
        }


def _checkpoint_body(checkpoint: dict) -> bytes:
    return canonical_bytes({k: v for k, v in checkpoint.items() if k != "signature"})


def _checkpoint_signature(
    checkpoint,
    *,
    log_id: str,
    key: bytes,
    verifier,
    label: str,
    problems: list[str],
) -> bool:
    if not isinstance(checkpoint, dict):
        problems.append(f"{label} is not an object")
        return False
    if checkpoint.get("log_id") != log_id:
        problems.append(
            f"{label} names log {checkpoint.get('log_id')!r}, not the configured {log_id!r}"
        )
        return False
    size = checkpoint.get("tree_size")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        problems.append(f"{label}.tree_size is not a positive integer")
        return False
    root = checkpoint.get("root_hash")
    if not isinstance(root, str) or len(root) != 64:
        problems.append(f"{label}.root_hash is not a 64-hex-character digest")
        return False
    try:
        bytes.fromhex(root)
    except ValueError:
        problems.append(f"{label}.root_hash is not hex")
        return False
    if parse_instant(checkpoint.get("issued_at")) is None:
        problems.append(f"{label}.issued_at is not a readable RFC 3339 instant")
        return False
    signature = checkpoint.get("signature")
    if not isinstance(signature, dict):
        problems.append(f"{label} carries no signature object")
        return False
    if signature.get("key_id") != "sha256:" + sha256_hex(key):
        problems.append(
            f"{label} is signed under {signature.get('key_id')!r}, not the key this receiver pinned"
        )
        return False
    if not verifier(
        signature.get("alg"),
        key,
        signature.get("value") or "",
        _checkpoint_body(checkpoint),
    ):
        problems.append(f"{label} signature does not verify under the receiver's publication key")
        return False
    return True


def _binds_to_grant(state: AuthorityState, authority: dict) -> tuple[bool, str]:
    """The same grant binding used for ordinary authority-state statements."""
    reference = authority.get("revocation_ref")
    body = {k: v for k, v in state.document.items() if k != "signature"}
    bound = "sha256:" + sha256_hex(canonical_bytes(body))
    named = state.document.get("authorization_id")
    expected = authority.get("authorization_id")
    by_hash = isinstance(reference, str) and bound == reference
    by_name = (
        isinstance(named, str)
        and named
        and named == expected
        and state.signer_key_id == authority.get("authorizer_key_id")
        and (state.authorizer_id is None or state.authorizer_id == authority.get("authorizer_id"))
    )
    if by_hash or by_name:
        return True, ""
    return False, (
        f"it hashes to {bound} and the grant names {reference!r}, and it does not name "
        f"grant {expected!r} under {authority.get('authorizer_key_id')!r}"
    )


def verify_publication(
    document,
    *,
    log_id: str | None,
    key: bytes | None,
    keys: dict[str, bytes] | None,
    verifier,
    instant,
    authority: dict | None,
) -> PublicationEvidence:
    """Verify a publication snapshot and select a bound statement.

    The publication must carry a complete entry list for its checkpoint. That
    makes the tree root and the previous-tree prefix independently recomputable
    from the record rather than trusted from a field beside them.
    """
    evidence = PublicationEvidence(supplied=1 if document is not None else 0)
    if document is None:
        return evidence
    if not isinstance(document, dict):
        evidence.reason = "publication evidence is not an object"
        return evidence
    if document.get("schema") != PUBLICATION_SCHEMA:
        evidence.reason = (
            f"publication declares schema {document.get('schema')!r}, not {PUBLICATION_SCHEMA}"
        )
        return evidence
    if not isinstance(log_id, str) or not log_id:
        evidence.reason = "no publication log id was configured, so the record is self-asserted"
        return evidence
    evidence.log_id = log_id
    if key is None:
        evidence.reason = "no publication key was configured, so the checkpoint has no trust anchor"
        return evidence
    evidence.publisher_key_id = "sha256:" + sha256_hex(key)
    if instant is None:
        evidence.reason = "the evaluation instant is missing, so publication freshness cannot be checked"
        return evidence
    if not isinstance(authority, dict):
        evidence.reason = "the receipt carries no grant for a published statement to bind to"
        return evidence

    problems: list[str] = []
    checkpoint = document.get("checkpoint")
    if not _checkpoint_signature(
        checkpoint, log_id=log_id, key=key, verifier=verifier, label="checkpoint", problems=problems
    ):
        evidence.reason = "; ".join(problems)
        return evidence
    checkpoint_issued = parse_instant(checkpoint["issued_at"])
    evidence.checkpoint_issued_at = _fmt(checkpoint_issued)
    evidence.tree_size = checkpoint["tree_size"]
    if checkpoint_issued < instant:
        evidence.reason = (
            f"the checkpoint was issued at {_fmt(checkpoint_issued)}, before the evaluation instant "
            f"{_fmt(instant)}: it cannot describe the present question"
        )
        return evidence
    if checkpoint["tree_size"] > MAX_PUBLICATION_ENTRIES:
        evidence.reason = (
            f"the publication has {checkpoint['tree_size']} entries, above the "
            f"{MAX_PUBLICATION_ENTRIES}-entry verifier limit"
        )
        return evidence

    entries = document.get("entries")
    if not isinstance(entries, list) or len(entries) != checkpoint["tree_size"]:
        evidence.reason = (
            "publication entries are not a complete list at the checkpoint's tree_size; "
            "a root cannot be recomputed from a subset"
        )
        return evidence

    leaves: list[str] = []
    loaded: list[AuthorityState] = []
    for index, entry in enumerate(entries):
        label = f"entry[{index}]"
        if not isinstance(entry, dict) or not isinstance(entry.get("statement"), dict):
            evidence.not_evidence.append(f"{label} carries no statement object")
            evidence.reason = "publication contains an unreadable entry"
            return evidence
        statement = entry["statement"]
        if statement.get("schema") != "nti.authority-state/1":
            evidence.not_evidence.append(f"{label} statement is not nti.authority-state/1")
            evidence.reason = "publication contains a statement with the wrong schema"
            return evidence
        state = load_authority_state_document(
            statement, verifier, None, keys, source=f"publication entry {index}"
        )
        if not state.verified:
            evidence.not_evidence.append(f"{label} statement is not verified: {state.why}")
            evidence.reason = "publication contains an unverified statement"
            return evidence
        body = {k: v for k, v in statement.items() if k != "signature"}
        leaves.append(sha256_hex(canonical_bytes(body)))
        loaded.append(state)

    computed_root = merkle_root(leaves)
    if computed_root != checkpoint["root_hash"]:
        evidence.reason = (
            f"entry list hashes to {computed_root} and the checkpoint names {checkpoint['root_hash']}"
        )
        return evidence

    previous = document.get("previous_checkpoint")
    if not isinstance(previous, dict):
        evidence.reason = (
            "no previous signed checkpoint was supplied: the record cannot show that its history "
            "is append-only"
        )
        return evidence
    previous_problems: list[str] = []
    if not _checkpoint_signature(
        previous, log_id=log_id, key=key, verifier=verifier, label="previous_checkpoint",
        problems=previous_problems,
    ):
        evidence.reason = "; ".join(previous_problems)
        return evidence
    previous_size = previous["tree_size"]
    if (
        not isinstance(previous_size, int)
        or isinstance(previous_size, bool)
        or previous_size <= 0
        or previous_size >= checkpoint["tree_size"]
    ):
        evidence.reason = "previous_checkpoint.tree_size is not a smaller positive size"
        return evidence
    previous_issued = parse_instant(previous["issued_at"])
    if previous_issued > checkpoint_issued:
        evidence.reason = "previous_checkpoint was issued after the current checkpoint"
        return evidence
    if merkle_root(leaves[:previous_size]) != previous["root_hash"]:
        evidence.reason = (
            "the first entries of the publication do not reproduce previous_checkpoint.root_hash: "
            "the supplied history is not append-only"
        )
        return evidence
    evidence.previous_tree_size = previous_size
    evidence.append_only = True

    candidates = []
    for state in loaded:
        bound, _ = _binds_to_grant(state, authority)
        if not bound:
            continue
        if state.issued_at is None:
            evidence.not_evidence.append("a bound publication statement carries no readable issued_at")
            continue
        if state.issued_at > checkpoint_issued:
            evidence.not_evidence.append(
                "a bound publication statement was issued after the checkpoint that contains it"
            )
            continue
        if state.issued_at < instant:
            evidence.not_evidence.append(
                "a bound publication statement was issued before the evaluation instant: it cannot "
                "say what was true at that instant"
            )
            continue
        candidates.append(state)

    if not candidates:
        evidence.verified = True
        evidence.reason = "the append-only record contains no bound statement that is timely for this grant"
        return evidence
    candidates.sort(key=lambda state: state.issued_at)
    latest = candidates[-1]
    tied = [state for state in candidates if state.issued_at == latest.issued_at]
    revoked = {state.revoked_at for state in tied}
    if len(revoked) > 1:
        evidence.reason = "bound statements at the same issue instant disagree about revocation"
        return evidence
    evidence.statement = latest
    evidence.statement_issued_at = _fmt(latest.issued_at)
    evidence.statement_revoked_at = _fmt(latest.revoked_at) if latest.revoked_at is not None else None
    evidence.verified = True
    evidence.reason = "checkpoint signatures and the append-only prefix verify"
    return evidence
