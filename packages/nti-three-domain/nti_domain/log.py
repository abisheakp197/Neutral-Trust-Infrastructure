"""An append-only log of what a receiver accepted, and replication between two.

`state.py` remembers receipts; it does not remember *the order they were
accepted in*. That matters the moment there is more than one receiver: two
receivers can agree on "this receipt was accepted" and disagree on whether it
came before or after a revocation, and nothing in a key/value table can tell
you which of them is out of order.

This module is the smallest thing that answers that question:

    every acceptance appends an entry
    each entry names the hash of the one before it
    the head is therefore a commitment to the whole history

Replication is a pull: a receiver asks a peer for entries after its own head,
checks that the peer's entry at each sequence number matches what it holds, and
refuses the rest of the batch at the first disagreement. A disagreement is
reported as divergence, with both hashes, because a human has to decide which
receiver is wrong — this module will not pick.

What this is not: consensus. Two receivers that both accept work while
partitioned produce two histories, and this module will report the divergence
rather than merge it. That is the honest shape of a log without a leader: it
detects, it does not heal.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

GENESIS = "0" * 64


class LogError(RuntimeError):
    pass


class Divergence(LogError):
    """A peer's history disagrees with ours at a sequence number."""

    def __init__(self, sequence: int, ours: str, theirs: str):
        self.sequence = sequence
        self.ours = ours
        self.theirs = theirs
        super().__init__(
            f"divergence at entry {sequence}: this receiver holds {ours[:16]}…, the peer sent "
            f"{theirs[:16]}…"
        )


def entry_hash(entry: dict[str, Any]) -> str:
    """The digest that chains one entry to the previous one."""
    body = {
        "sequence": entry["sequence"],
        "prev_hash": entry["prev_hash"],
        "receipt_id": entry["receipt_id"],
        "receipt_digest": entry["receipt_digest"],
        "verdict": entry["verdict"],
        "recorded_at": entry["recorded_at"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class Ingest:
    accepted: int
    duplicates: int
    divergence: Divergence | None


class AppendOnlyLog:
    """Entries in the same database as the rest of the receiver's state."""

    def __init__(self, database):
        self.database = database

    # -- reading ----------------------------------------------------------

    def head(self) -> dict[str, Any] | None:
        rows = self.database.query(
            "SELECT sequence, entry_hash, prev_hash, receipt_id, receipt_digest, verdict, "
            "recorded_at FROM log_entries ORDER BY sequence DESC LIMIT 1"
        )
        return dict(rows[0]) if rows else None

    def entries(self, after: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        rows = self.database.query(
            "SELECT sequence, entry_hash, prev_hash, receipt_id, receipt_digest, verdict, "
            "recorded_at FROM log_entries WHERE sequence > ? ORDER BY sequence LIMIT ?",
            (after, limit),
        )
        return [dict(row) for row in rows]

    def get_log(self, after: int = 0, limit: int = 500) -> dict[str, Any]:
        """The shape a peer answers with, so a log can serve as its own peer."""
        return {
            "entries": self.entries(after=after, limit=limit),
            "head": self.head(),
            "length": self.length(),
        }

    def contains(self, receipt_id: str) -> bool:
        return bool(self.database.query(
            "SELECT 1 FROM log_entries WHERE receipt_id = ? LIMIT 1", (receipt_id,)
        ))

    def length(self) -> int:
        rows = self.database.query("SELECT COUNT(*) AS count FROM log_entries")
        return int(rows[0]["count"]) if rows else 0

    # -- writing ----------------------------------------------------------

    def append(
        self, *, receipt_id: str, receipt_digest: str, verdict: str, recorded_at: str
    ) -> dict[str, Any]:
        """Append one acceptance. The tail is read and written under one lock."""
        with self.database.claim_lock():
            head = self.head()
            sequence = (head["sequence"] + 1) if head else 1
            previous = head["entry_hash"] if head else GENESIS
            entry = {
                "sequence": sequence,
                "prev_hash": previous,
                "receipt_id": receipt_id,
                "receipt_digest": receipt_digest,
                "verdict": verdict,
                "recorded_at": recorded_at,
            }
            entry["entry_hash"] = entry_hash(entry)
            self.database.execute(
                "INSERT INTO log_entries (sequence, entry_hash, prev_hash, receipt_id, "
                "receipt_digest, verdict, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    entry["sequence"], entry["entry_hash"], entry["prev_hash"],
                    entry["receipt_id"], entry["receipt_digest"], entry["verdict"],
                    entry["recorded_at"],
                ),
            )
            return entry

    # -- checking ---------------------------------------------------------

    def verify(self, entries: Sequence[dict[str, Any]] | None = None) -> list[str]:
        """Recompute the chain. Empty means every link holds."""
        batch = list(entries) if entries is not None else self.entries(limit=1_000_000)
        failures: list[str] = []
        previous = GENESIS
        expected_sequence = 1
        for entry in batch:
            if entry["sequence"] != expected_sequence:
                failures.append(
                    f"entry {entry['sequence']} follows {expected_sequence - 1}: the log has a gap"
                )
            if entry["prev_hash"] != previous:
                failures.append(
                    f"entry {entry['sequence']} names {entry['prev_hash'][:16]}… as its "
                    f"predecessor, the entry before it hashes to {previous[:16]}…"
                )
            recomputed = entry_hash(entry)
            if entry["entry_hash"] != recomputed:
                failures.append(
                    f"entry {entry['sequence']} hashes to {recomputed[:16]}…, it claims "
                    f"{entry['entry_hash'][:16]}…"
                )
            previous = entry["entry_hash"]
            expected_sequence = entry["sequence"] + 1
        return failures

    # -- replicating ------------------------------------------------------

    def ingest(self, entries: Iterable[dict[str, Any]]) -> Ingest:
        """Take a peer's entries, or stop at the first disagreement.

        An entry we already hold is a duplicate, not an error: replication is a
        pull and a pull repeats. An entry at a sequence we hold with a different
        hash is divergence, and the rest of the batch is refused rather than
        applied on top of a history we do not share.
        """
        accepted = 0
        duplicates = 0
        for entry in entries:
            missing = [
                name for name in ("sequence", "prev_hash", "receipt_id", "receipt_digest",
                                  "verdict", "recorded_at", "entry_hash")
                if name not in entry
            ]
            if missing:
                raise LogError(f"entry {entry.get('sequence')} is missing {', '.join(missing)}")
            if entry["entry_hash"] != entry_hash(entry):
                raise LogError(
                    f"entry {entry['sequence']} does not hash to what it claims: it was edited "
                    "in flight"
                )
            row = self.database.query(
                "SELECT entry_hash FROM log_entries WHERE sequence = ?", (entry["sequence"],)
            )
            if row:
                if row[0]["entry_hash"] == entry["entry_hash"]:
                    duplicates += 1
                    continue
                return Ingest(accepted, duplicates, Divergence(
                    entry["sequence"], row[0]["entry_hash"], entry["entry_hash"]
                ))
            head = self.head()
            previous = head["entry_hash"] if head else GENESIS
            if entry["prev_hash"] != previous:
                raise LogError(
                    f"entry {entry['sequence']} follows {entry['prev_hash'][:16]}…, this log "
                    f"ends at {previous[:16]}…: the batch has a gap"
                )
            self.database.execute(
                "INSERT INTO log_entries (sequence, entry_hash, prev_hash, receipt_id, "
                "receipt_digest, verdict, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    entry["sequence"], entry["entry_hash"], entry["prev_hash"],
                    entry["receipt_id"], entry["receipt_digest"], entry["verdict"],
                    entry["recorded_at"],
                ),
            )
            accepted += 1
        return Ingest(accepted, duplicates, None)


class Replicator:
    """Pull a peer's log into a local one.

    A pull rather than a push: the receiver that wants the history asks for it,
    so a peer that is behind cannot overwrite a receiver that is ahead, and a
    receiver that is down does not stop the other from working.

    `transport` is anything with `get_log(after, limit)` and `post_log(entries)`
    returning the peer's answer. `EvidenceClient` grows those two methods; this
    class exists so the replication policy is tested without an HTTP server when
    that is not what is being tested.
    """

    def __init__(self, peer, *, limit: int = 500, max_rounds: int = 1_000):
        self.peer = peer
        self.limit = limit
        self.max_rounds = max_rounds

    def pull(self, local: AppendOnlyLog) -> dict[str, Any]:
        """Copy every entry the peer holds beyond ours. Stops at divergence."""
        accepted = 0
        duplicates = 0
        for _ in range(self.max_rounds):
            head = local.head()
            after = head["sequence"] if head else 0
            answer = self.peer.get_log(after=after, limit=self.limit)
            entries = answer.get("entries") or []
            if not entries:
                break
            outcome = local.ingest(entries)
            accepted += outcome.accepted
            duplicates += outcome.duplicates
            if outcome.divergence is not None:
                return {
                    "accepted": accepted,
                    "duplicates": duplicates,
                    "divergence": {
                        "sequence": outcome.divergence.sequence,
                        "ours": outcome.divergence.ours,
                        "theirs": outcome.divergence.theirs,
                    },
                    "head": local.head(),
                }
            if len(entries) < self.limit:
                break
        return {"accepted": accepted, "duplicates": duplicates, "divergence": None,
                "head": local.head()}
