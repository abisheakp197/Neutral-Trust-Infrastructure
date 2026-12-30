"""A reference replicated log for one logical verifier.

This is the piece that turns "the verifier says it was applied at 10:30" into
"a quorum of this verifier's replicas committed the application at position 7,
and the decision at position 9". It is deliberately small and deliberately not
a consensus library.

What it is
    A coordinator that proposes events to a static set of replicas, each of
    which appends the event to its own durable log and signs the position it
    accepted. A commit is published only when the configured quorum of distinct
    replicas has signed the *same* position statement. Replicas refuse to sign
    two different entries at one position, and they persist that refusal, so a
    restarted replica cannot be talked into re-signing a fork.

What it is not
    Not Raft, not Paxos, not ZAB. There is no leader election, no log
    truncation, no dynamic membership, no Byzantine tolerance. The coordinator
    is a single process and is a single point of *liveness*: if it stops, no new
    events are committed, and a reader gets `quorum_unavailable`, not a verdict.
    Safety does not depend on the coordinator being correct -- a wrong entry is
    either signed by the replicas or not published -- but liveness does.

    It is therefore not a deployment recommendation for a production trust
    fabric. The contract it implements is the one a real coordination service
    has to satisfy; `docs/consensus-contract.md` states that contract, and
    `ConsensusBackend` below is the seam where etcd, ZooKeeper, or a Raft
    library would be substituted. What this module buys today is that the
    verifier's fail-closed paths, the ordering proofs, and the conformance
    vectors are exercised against a log that really does commit, really does
    lose quorum, and really does diverge when a replica is corrupted.

Fault model
    Crash faults. A minority of replicas may stop, restart, or be restored from
    an older backup; the log keeps committing while a quorum is up, and the
    restored replica's history is repaired from the committed prefix on the next
    `recover()`. A replica that holds a different entry at a committed position
    makes the log refuse to serve that position at all (`divergence`), because
    choosing one of the two would be choosing a history.

    Not covered: a replica that signs a fork and lies about it (Byzantine), a
    coordinator that colludes with a quorum of replicas, operators who can read
    every replica's key, and clocks. Nothing here uses a clock for ordering.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path

from . import ordering
from .canonical import canonical_bytes, key_id, merkle_root, sha256_hex

_LOCK_SUFFIX = ".lock"


class LogError(RuntimeError):
    """A submission that must not become a commit."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _write_atomic(path: Path, data: str | bytes, mode: int | None = None) -> None:
    tmp = path.with_name(path.name + ".tmp")
    payload = data.encode("utf-8") if isinstance(data, str) else data
    with open(tmp, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def _append_durable(path: Path, line: str) -> None:
    with open(path, "ab") as handle:
        handle.write(line.encode("utf-8") + b"\n")
        handle.flush()
        os.fsync(handle.fileno())


@dataclass
class Replica:
    """One physical replica: a durable log plus the positions it has signed."""

    replica_id: str
    directory: Path
    secret_key: bytes
    public_key: bytes
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def log_path(self) -> Path:
        return self.directory / "log.jsonl"

    @property
    def signed_path(self) -> Path:
        return self.directory / "signed.json"

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    @classmethod
    def create(cls, directory: Path, replica_id: str) -> "Replica":
        from dilithium_py.ml_dsa import ML_DSA_87

        directory.mkdir(parents=True, exist_ok=True)
        public, secret = ML_DSA_87.keygen()
        _write_atomic(directory / "key.hex", secret.hex(), mode=0o600)
        _write_atomic(directory / "key.pub", public.hex())
        _write_atomic(directory / "signed.json", "{}")
        return cls.load(directory, replica_id)

    @classmethod
    def load(cls, directory: Path, replica_id: str) -> "Replica":
        secret = bytes.fromhex((directory / "key.hex").read_text(encoding="utf-8").strip())
        public = bytes.fromhex((directory / "key.pub").read_text(encoding="utf-8").strip())
        return cls(directory=directory, replica_id=replica_id, secret_key=secret, public_key=public)

    # --- durable state ----------------------------------------------------

    def entries(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        out: list[dict] = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        out.sort(key=lambda record: record["entry"]["sequence"])
        return out

    def signed(self) -> dict[str, dict]:
        path = self.signed_path
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _remember(self, position: str, record: dict) -> None:
        signed = self.signed()
        signed[position] = {
            "entry_digest": record["entry_digest"],
            "root": record["root"],
            "tree_size": record["tree_size"],
            "signature": record["signature"],
        }
        _write_atomic(self.signed_path, json.dumps(signed, sort_keys=True))

    def head(self) -> tuple[str | None, int]:
        entries = self.entries()
        if not entries:
            return None, 0
        return entries[-1]["entry_digest"], len(entries)

    def root_at(self, tree_size: int) -> str | None:
        entries = self.entries()[:tree_size]
        if len(entries) != tree_size:
            return None
        return merkle_root([record["entry_digest"][7:] for record in entries])

    # --- the acceptance rule ----------------------------------------------

    def accept(self, entry: dict) -> dict:
        """Append `entry` and sign its position, or refuse and say why.

        The refusal is the whole safety argument: a replica that has already
        signed one entry at (epoch, sequence) will not sign another, so a second
        entry can only reach a quorum if a quorum of replicas is dishonest or
        is not the quorum the receiver configured.
        """
        from dilithium_py.ml_dsa import ML_DSA_87

        digest = ordering.entry_digest(entry)
        position = f"{entry['epoch']}:{entry['sequence']}"
        with self._lock:
            signed = self.signed()
            held = signed.get(position)
            if held is not None:
                if held["entry_digest"] != digest:
                    raise LogError(
                        "replica_conflict",
                        f"{self.replica_id} already signed {held['entry_digest']} at {position}",
                    )
                # Same entry, already signed: return the existing signature so a
                # retry is idempotent rather than a second write.
                return {
                    "replica_id": self.replica_id,
                    "root": held["root"],
                    "tree_size": held["tree_size"],
                    "signature": held["signature"],
                }
            previous = self.entries()
            if entry["sequence"] != len(previous) + 1:
                raise LogError(
                    "sequence_gap",
                    f"{self.replica_id} holds {len(previous)} entries and was offered position "
                    f"{entry['sequence']}",
                )
            expected_prev = previous[-1]["entry_digest"][7:] if previous else "0" * 64
            if entry["prev_hash"] != expected_prev:
                raise LogError(
                    "chain_mismatch",
                    f"{self.replica_id}: entry names prev_hash {entry['prev_hash']} and its log ends "
                    f"at {expected_prev}",
                )
            tree_size = entry["sequence"]
            root = merkle_root([record["entry_digest"][7:] for record in previous] + [digest[7:]])
            statement = ordering.commit_statement(
                logical_verifier_id=entry["logical_verifier_id"],
                membership_digest=entry["membership_digest"],
                epoch=entry["epoch"],
                sequence=entry["sequence"],
                event_id=entry["event_id"],
                entry_digest_hex=digest,
                root=root,
                tree_size=tree_size,
            )
            signature = {
                "alg": ordering.ALG,
                "key_id": self.key_id,
                "value": ML_DSA_87.sign(self.secret_key, statement).hex(),
            }
            record = {
                "entry": entry,
                "entry_digest": digest,
                "root": root,
                "tree_size": tree_size,
                "signature": signature,
            }
            # The log line goes first: a crash between the two writes leaves an
            # entry that is not yet signed, which the next attempt re-signs with
            # the same digest. The reverse order would leave a signature for an
            # entry the replica cannot show.
            _append_durable(self.log_path, json.dumps(record, sort_keys=True))
            self._remember(position, record)
            return {
                "replica_id": self.replica_id,
                "root": root,
                "tree_size": tree_size,
                "signature": signature,
            }


class ConsensusBackend:
    """The seam a real coordination service plugs into.

    A backend is asked to commit one entry at one position and either returns
    authenticated acks from a quorum or raises `LogError`. Everything above this
    class -- ordering proofs, conformance vectors, receiver policy -- is written
    against the acks, not against the replicas, so replacing `ReplicatedLog`
    with an etcd- or Raft-backed backend changes no verifier behaviour.
    """

    def propose(self, entry: dict) -> list[dict]:  # pragma: no cover - interface
        raise NotImplementedError

    def committed_prefix(self) -> list[dict]:  # pragma: no cover - interface
        raise NotImplementedError

    def checkpoint(self, previous_checkpoint_digest: str | None = None) -> dict:  # pragma: no cover
        raise NotImplementedError


@dataclass
class ReplicatedLog(ConsensusBackend):
    """The reference backend: static membership, quorum acks, durable replicas."""

    directory: Path
    logical_verifier_id: str
    epoch: int
    required: int
    replicas: dict[str, Replica]
    membership: ordering.Membership
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    # --- construction -----------------------------------------------------

    @classmethod
    def initialise(
        cls,
        directory: Path,
        logical_verifier_id: str,
        replica_ids: list[str],
        required: int,
        *,
        epoch: int = 1,
    ) -> "ReplicatedLog":
        directory = Path(directory)
        if required < 1 or required > len(replica_ids):
            raise ValueError("quorum must be between 1 and the number of replicas")
        if len(set(replica_ids)) != len(replica_ids):
            raise ValueError("replica ids must be distinct")
        replicas: dict[str, Replica] = {}
        for replica_id in replica_ids:
            replicas[replica_id] = Replica.create(directory / "replicas" / replica_id, replica_id)
        keys = {replica.replica_id: replica.key_id for replica in replicas.values()}
        document = ordering.membership_document(logical_verifier_id, keys, required)
        _write_atomic(directory / "membership.json", json.dumps(document, indent=1, sort_keys=True) + "\n")
        _write_atomic(directory / "epoch", f"{epoch}\n")
        (directory / "checkpoints.jsonl").touch()
        (directory / "committed.jsonl").touch()
        (directory / "index.json").touch()
        if not (directory / "index.json").read_text(encoding="utf-8").strip():
            _write_atomic(directory / "index.json", "{}")
        return cls.load(directory)

    @classmethod
    def load(cls, directory: Path) -> "ReplicatedLog":
        directory = Path(directory)
        document = json.loads((directory / "membership.json").read_text(encoding="utf-8"))
        membership = ordering.load_membership(document)
        if membership.problems:
            raise LogError("membership_invalid", "; ".join(membership.problems))
        epoch = int((directory / "epoch").read_text(encoding="utf-8").strip())
        replicas = {
            replica_id: Replica.load(directory / "replicas" / replica_id, replica_id)
            for replica_id in membership.replicas
        }
        for replica in replicas.values():
            if membership.replicas[replica.replica_id] != replica.key_id:
                raise LogError(
                    "membership_key_mismatch",
                    f"{replica.replica_id}: membership pins {membership.replicas[replica.replica_id]} "
                    f"and the replica holds {replica.key_id}",
                )
        return cls(
            directory=directory,
            logical_verifier_id=membership.logical_verifier_id,
            epoch=epoch,
            required=membership.required,
            replicas=replicas,
            membership=membership,
        )

    # --- state ------------------------------------------------------------

    def membership_document(self) -> dict:
        return json.loads((self.directory / "membership.json").read_text(encoding="utf-8"))

    @property
    def index(self) -> dict:
        text = (self.directory / "index.json").read_text(encoding="utf-8").strip()
        return json.loads(text) if text else {}

    def _remember_index(self, event_id: str, epoch: int, sequence: int) -> None:
        index = self.index
        index[event_id] = {"epoch": epoch, "sequence": sequence}
        _write_atomic(self.directory / "index.json", json.dumps(index, indent=1, sort_keys=True))

    @property
    def committed_path(self) -> Path:
        return self.directory / "committed.jsonl"

    def committed_prefix(self) -> list[dict]:
        """What a quorum committed, in position order, from the coordinator's record.

        The coordinator writes this file after it has the acks, so it is the
        authoritative list of committed positions. Reading it rather than
        intersecting live replica state is what stops a partially wiped replica
        set from being read as "history is shorter than it was": a lost replica
        is a lost copy, not an un-committed event.
        """
        path = self.committed_path
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def last_position(self) -> tuple[int, int | None]:
        prefix = self.committed_prefix()
        if not prefix:
            return self.epoch, None
        return prefix[-1]["entry"]["epoch"], prefix[-1]["entry"]["sequence"]

    # --- writing ----------------------------------------------------------

    def propose(self, entry: dict) -> list[dict]:
        acks: list[dict] = []
        failures: list[str] = []
        for replica in self.replicas.values():
            try:
                acks.append(replica.accept(entry))
            except LogError as exc:
                failures.append(f"{replica.replica_id}: {exc.reason} ({exc.detail})")
        if len(acks) < self.required:
            raise LogError(
                "quorum_unavailable",
                f"{len(acks)} of {self.required} required replicas accepted the entry"
                + ("; " + "; ".join(failures) if failures else ""),
            )
        roots = {(ack["root"], ack["tree_size"]) for ack in acks}
        if len(roots) > 1:
            raise LogError(
                "replica_divergence",
                f"replicas disagree about the tree head at this position: {sorted(roots)}",
            )
        return acks

    def submit(
        self,
        *,
        kind: str,
        event_id: str,
        record_digest: str,
        subject_digest: str,
        recorded_at: str | None = None,
    ) -> dict:
        """Commit one event and return its `nti.verifier.commit/1` proof."""
        if kind not in ordering.KINDS:
            raise LogError("unknown_kind", f"{kind!r} is not one of {list(ordering.KINDS)}")
        with self._lock:
            existing = self.index.get(event_id)
            if existing is not None:
                prefix = self.committed_prefix()
                for record in prefix:
                    if (
                        record["entry"]["epoch"] == existing["epoch"]
                        and record["entry"]["sequence"] == existing["sequence"]
                    ):
                        entry = record["entry"]
                        if entry["record_digest"] != record_digest:
                            raise LogError(
                                "event_id_reuse",
                                f"event {event_id!r} was committed for {entry['record_digest']} and is "
                                f"now offered for {record_digest}",
                            )
                        return self.commit_document(record, acks=self._acks_for(record))
                raise LogError(
                    "index_stale",
                    f"event {event_id!r} is indexed at {existing} but no committed entry is there",
                )
            prefix = self.committed_prefix()
            sequence = len(prefix) + 1
            previous = prefix[-1]["entry_digest"][7:] if prefix else "0" * 64
            entry = {
                "schema": ordering.ENTRY,
                "logical_verifier_id": self.logical_verifier_id,
                "membership_digest": self.membership.digest,
                "epoch": self.epoch,
                "sequence": sequence,
                "event_id": event_id,
                "kind": kind,
                "record_digest": record_digest,
                "subject_digest": subject_digest,
                "recorded_at": recorded_at,
                "prev_hash": previous,
            }
            acks = self.propose(entry)
            digest = ordering.entry_digest(entry)
            tree_size = sequence
            root = acks[0]["root"]
            record = {
                "entry": entry,
                "entry_digest": digest,
                "root": root,
                "tree_size": tree_size,
                "signature": acks[0]["signature"],
            }
            _append_durable(
                self.committed_path,
                json.dumps(
                    {
                        "entry": entry,
                        "entry_digest": digest,
                        "root": root,
                        "tree_size": tree_size,
                    },
                    sort_keys=True,
                ),
            )
            self._remember_index(event_id, self.epoch, sequence)
            return self.commit_document(record, acks=acks)

    def _acks_for(self, record: dict) -> list[dict]:
        entry = record["entry"]
        position = f"{entry['epoch']}:{entry['sequence']}"
        acks: list[dict] = []
        for replica in self.replicas.values():
            held = replica.signed().get(position)
            if held is None or held["entry_digest"] != record["entry_digest"]:
                continue
            acks.append(
                {
                    "replica_id": replica.replica_id,
                    "root": held["root"],
                    "tree_size": held["tree_size"],
                    "signature": held["signature"],
                }
            )
        return acks

    def commit_document(self, record: dict, *, acks: list[dict] | None = None) -> dict:
        entry = record["entry"]
        return {
            "schema": ordering.COMMIT,
            "logical_verifier_id": entry["logical_verifier_id"],
            "membership_digest": entry["membership_digest"],
            "entry": entry,
            "entry_digest": record["entry_digest"],
            "root": record["root"],
            "tree_size": record["tree_size"],
            "quorum": {"required": self.required, "of": len(self.replicas)},
            "acks": [
                {"replica_id": ack["replica_id"], "signature": ack["signature"]}
                for ack in sorted(acks if acks is not None else [], key=lambda item: item["replica_id"])
            ],
        }

    def commit_at(self, sequence: int) -> dict | None:
        prefix = self.committed_prefix()
        if sequence < 1 or sequence > len(prefix):
            return None
        record = prefix[sequence - 1]
        return self.commit_document(record, acks=self._acks_for(record))

    def find_commit(self, event_id: str) -> dict | None:
        for record in self.committed_prefix():
            if record["entry"]["event_id"] == event_id:
                return self.commit_document(record, acks=self._acks_for(record))
        return None

    # --- checkpoints ------------------------------------------------------

    def checkpoints(self) -> list[dict]:
        path = self.directory / "checkpoints.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def checkpoint(self, previous_checkpoint_digest: str | None = None) -> dict:
        prefix = self.committed_prefix()
        if not prefix:
            raise LogError("nothing_committed", "a checkpoint needs at least one committed entry")
        head = prefix[-1]
        entry = head["entry"]
        if previous_checkpoint_digest is None:
            existing = self.checkpoints()
            previous_checkpoint_digest = (
                ordering.checkpoint_digest(existing[-1]) if existing else None
            )
        document = {
            "schema": ordering.CHECKPOINT,
            "logical_verifier_id": self.logical_verifier_id,
            "membership_digest": self.membership.digest,
            "epoch": entry["epoch"],
            "sequence": entry["sequence"],
            "root": head["root"],
            "tree_size": head["tree_size"],
            "previous_checkpoint_digest": previous_checkpoint_digest,
        }
        statement = ordering.checkpoint_statement(document)
        from dilithium_py.ml_dsa import ML_DSA_87

        acks: list[dict] = []
        failures: list[str] = []
        for replica in self.replicas.values():
            if replica.root_at(document["tree_size"]) != document["root"]:
                failures.append(f"{replica.replica_id}: tree head differs from the checkpoint")
                continue
            acks.append(
                {
                    "replica_id": replica.replica_id,
                    "signature": {
                        "alg": ordering.ALG,
                        "key_id": replica.key_id,
                        "value": ML_DSA_87.sign(replica.secret_key, statement).hex(),
                    },
                }
            )
        if len(acks) < self.required:
            raise LogError(
                "quorum_unavailable",
                f"{len(acks)} of {self.required} required replicas signed the checkpoint"
                + ("; " + "; ".join(failures) if failures else ""),
            )
        document["acks"] = sorted(acks, key=lambda item: item["replica_id"])
        _append_durable(self.directory / "checkpoints.jsonl", json.dumps(document, sort_keys=True))
        return document

    def inclusion_anchor(self, sequence: int, checkpoint: dict) -> dict:
        """The proof that entry `sequence` is in `checkpoint`'s tree."""
        prefix = self.committed_prefix()
        if sequence < 1 or sequence > len(prefix):
            raise LogError("no_such_position", f"position {sequence} is not committed")
        leaves = [record["entry_digest"][7:] for record in prefix[: checkpoint["tree_size"]]]
        index = sequence - 1
        from .canonical import inclusion_path

        return {
            "checkpoint_digest": ordering.checkpoint_digest(checkpoint),
            "tree_size": checkpoint["tree_size"],
            "root": checkpoint["root"],
            "path": inclusion_path(leaves, index),
        }

    # --- epochs -----------------------------------------------------------

    def advance_epoch(self, new_epoch: int) -> dict:
        """Move to a new epoch, but only across a signed checkpoint.

        An epoch with no checkpoint at its boundary would leave two histories
        with no way to say which came first, so the transition refuses without
        one.
        """
        if new_epoch <= self.epoch:
            raise LogError("epoch_not_advancing", f"{new_epoch} does not follow {self.epoch}")
        prefix = self.committed_prefix()
        if prefix:
            existing = self.checkpoints()
            if not existing or existing[-1]["epoch"] != self.epoch:
                raise LogError(
                    "checkpoint_required",
                    f"epoch {self.epoch} must be closed by a checkpoint before epoch {new_epoch} starts",
                )
        self.epoch = new_epoch
        _write_atomic(self.directory / "epoch", f"{new_epoch}\n")
        return {"epoch": new_epoch}

    # --- recovery and health ----------------------------------------------

    def recover(self) -> dict:
        """Check every replica's chain and repair the ones that fell behind.

        A replica may be behind (crash, restore from backup). It may not hold a
        different entry at a committed position; that is divergence, and the log
        says so rather than picking a side.
        """
        prefix = self.committed_prefix()
        report: dict = {
            "committed_sequences": len(prefix),
            "epoch": self.epoch,
            "repaired": [],
            "divergence": [],
            "chain_errors": [],
        }
        for replica_id, replica in self.replicas.items():
            entries = replica.entries()
            previous = "0" * 64
            for position, record in enumerate(entries, start=1):
                entry = record["entry"]
                if entry["sequence"] != position:
                    report["chain_errors"].append(f"{replica_id}: position {position} holds {entry['sequence']}")
                if entry["prev_hash"] != previous:
                    report["chain_errors"].append(f"{replica_id}: chain breaks at position {position}")
                recomputed = ordering.entry_digest(entry)
                if recomputed != record["entry_digest"]:
                    report["chain_errors"].append(f"{replica_id}: entry at {position} hashes differently")
                previous = record["entry_digest"][7:]
            for position, record in enumerate(prefix, start=1):
                if len(entries) >= position:
                    if entries[position - 1]["entry_digest"] != record["entry_digest"]:
                        report["divergence"].append(
                            f"{replica_id}: holds {entries[position - 1]['entry_digest']} at position "
                            f"{position}, the committed entry is {record['entry_digest']}"
                        )
                    continue
                try:
                    replica.accept(record["entry"])
                    report["repaired"].append(f"{replica_id}: position {position}")
                except LogError as exc:
                    report["divergence"].append(f"{replica_id}: cannot be repaired ({exc.reason}: {exc.detail})")
        report["ok"] = not report["divergence"] and not report["chain_errors"]
        return report

    def health(self) -> dict:
        """Liveness and ordering-readiness, which are different questions.

        `live` says the process can answer. `ordering_ready` says it can commit
        an event *now*: a replica set that has lost quorum is live and must not be
        used for an authorization decision that needs ordering.
        """
        prefix = self.committed_prefix()
        per_replica = {}
        reachable = 0
        for replica_id, replica in self.replicas.items():
            entries = replica.entries()
            tail_ok = len(entries) >= len(prefix)
            per_replica[replica_id] = {
                "entries": len(entries),
                "up_to_date": tail_ok,
                "key_id": replica.key_id,
            }
            if tail_ok:
                reachable += 1
        divergence = self.recover()["divergence"] if prefix or any(
            replica.entries() for replica in self.replicas.values()
        ) else []
        return {
            "schema": "nti.verifier.health/1",
            "logical_verifier_id": self.logical_verifier_id,
            "epoch": self.epoch,
            "configuration_version": self.membership.configuration_version,
            "membership_digest": self.membership.digest,
            "quorum": {"required": self.required, "of": len(self.replicas)},
            "committed_sequence": len(prefix),
            "clock_independent": True,
            "live": True,
            "ordering_ready": reachable >= self.required and not divergence,
            "replicas": per_replica,
            "divergence": divergence,
        }
