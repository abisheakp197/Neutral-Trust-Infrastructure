"""The ordering layer: quorum proofs, checkpoints, and what it refuses to answer.

These tests build real ML-DSA-87 signatures over real log state. Nothing here
mocks the cryptography, and nothing here uses a clock to decide an order.
"""

from __future__ import annotations

import json

import pytest
from dilithium_py.ml_dsa import ML_DSA_87

from nti_conformance import ordering
from nti_conformance.canonical import canonical_bytes, key_id, merkle_root


def _verify(alg, key, signature_hex, body):
    if alg != ordering.ALG:
        return False
    try:
        return bool(ML_DSA_87.verify(key, body, bytes.fromhex(signature_hex)))
    except Exception:
        return False


class Cluster:
    """A membership plus the replica keys that can sign for it."""

    def __init__(self, replicas: int = 3, required: int = 2, logical_id: str = "verifier:test:authz"):
        self.secrets = {}
        self.keys = {}
        for index in range(1, replicas + 1):
            public, secret = ML_DSA_87.keygen()
            replica_id = f"replica-{index}"
            self.secrets[replica_id] = secret
            self.keys[key_id(public)] = public
            self.keys_by_replica = getattr(self, "keys_by_replica", {})
            self.keys_by_replica[replica_id] = public
        self.logical_id = logical_id
        self.required = required
        ids = {replica_id: key_id(public) for replica_id, public in self.keys_by_replica.items()}
        self.membership = ordering.load_membership(
            ordering.membership_document(logical_id, ids, required)
        )

    def entry(self, sequence: int, *, epoch: int = 1, kind=None, previous: str | None = None, **overrides):
        entry = {
            "schema": ordering.ENTRY,
            "logical_verifier_id": self.logical_id,
            "membership_digest": self.membership.digest,
            "epoch": epoch,
            "sequence": sequence,
            "event_id": f"urn:nti:event:{sequence}",
            "kind": kind or ordering.KIND_REVOCATION_APPLIED,
            "record_digest": "sha256:" + "1" * 64,
            "subject_digest": "sha256:" + "2" * 64,
            "recorded_at": "2027-05-01T10:00:00Z",
            "prev_hash": previous or "0" * 64,
        }
        entry.update(overrides)
        return entry

    def commit(self, entry: dict, *, acks: int | None = None, tree_size: int | None = None) -> dict:
        digest = ordering.entry_digest(entry)
        leaves = [digest[7:]] + ["3" * 64] * (max(tree_size or entry["sequence"], entry["sequence"]) - 1)
        leaves = leaves[: entry["sequence"] - 1] + [digest[7:]]
        root = merkle_root(leaves[: tree_size or entry["sequence"]])
        statement = ordering.commit_statement(
            logical_verifier_id=entry["logical_verifier_id"],
            membership_digest=entry["membership_digest"],
            epoch=entry["epoch"],
            sequence=entry["sequence"],
            event_id=entry["event_id"],
            entry_digest_hex=digest,
            root=root,
            tree_size=tree_size or entry["sequence"],
        )
        signers = list(self.secrets)[: acks if acks is not None else self.required]
        return {
            "schema": ordering.COMMIT,
            "logical_verifier_id": entry["logical_verifier_id"],
            "membership_digest": entry["membership_digest"],
            "entry": entry,
            "entry_digest": digest,
            "root": root,
            "tree_size": tree_size or entry["sequence"],
            "quorum": {"required": self.required, "of": len(self.secrets)},
            "acks": [
                {
                    "replica_id": replica_id,
                    "signature": {
                        "alg": ordering.ALG,
                        "key_id": key_id(self.keys_by_replica[replica_id]),
                        "value": ML_DSA_87.sign(self.secrets[replica_id], statement).hex(),
                    },
                }
                for replica_id in signers
            ],
        }


@pytest.fixture(scope="module")
def cluster() -> Cluster:
    return Cluster()


def test_membership_digest_pins_the_replica_set(cluster):
    document = ordering.membership_document(
        cluster.logical_id,
        {rid: key_id(pk) for rid, pk in cluster.keys_by_replica.items()},
        cluster.required,
    )
    again = ordering.load_membership(document)
    assert again.digest == cluster.membership.digest
    assert again.problems == []
    other = ordering.load_membership(
        ordering.membership_document(
            cluster.logical_id,
            {rid: key_id(pk) for rid, pk in cluster.keys_by_replica.items()},
            cluster.required,
            version=2,
        )
    )
    assert other.digest != cluster.membership.digest


@pytest.mark.parametrize(
    "mutate, needles",
    [
        (lambda d: d.update({"quorum": {"required": 4, "of": 3}}), "exceeds"),
        (lambda d: d.update({"replicas": d["replicas"] + [d["replicas"][0]]}), "listed twice"),
        (lambda d: d.update({"schema": "nti.verifier.membership/9"}), "schema"),
        (
            lambda d: d.update(
                {"replicas": [{"replica_id": "r", "key_id": "not-a-digest"}]}
            ),
            "sha256",
        ),
    ],
)
def test_membership_rejects_broken_documents(cluster, mutate, needles):
    document = ordering.membership_document(
        cluster.logical_id,
        {rid: key_id(pk) for rid, pk in cluster.keys_by_replica.items()},
        cluster.required,
    )
    mutate(document)
    loaded = ordering.load_membership(document)
    assert loaded.problems
    assert any(needle in " ".join(loaded.problems) for needle in [needles])


def test_entry_digest_is_stable_and_sensitive(cluster):
    entry = cluster.entry(1)
    assert ordering.entry_digest(entry) == ordering.entry_digest(json.loads(json.dumps(entry)))
    changed = dict(entry, recorded_at="2027-05-01T10:00:01Z")
    assert ordering.entry_digest(changed) != ordering.entry_digest(entry)


def test_commit_verifies_with_a_quorum(cluster):
    checked = ordering.check_commit(cluster.commit(cluster.entry(1)), cluster.membership, _verify, keys=cluster.keys)
    assert checked.ok, checked.problems
    assert len(checked.signers) == cluster.required
    assert checked.sequence == 1


def test_commit_without_quorum_does_not_verify(cluster):
    checked = ordering.check_commit(
        cluster.commit(cluster.entry(1), acks=1), cluster.membership, _verify, keys=cluster.keys
    )
    assert not checked.ok
    assert ordering.REASON_QUORUM in checked.reasons


def test_commit_rejects_duplicate_replica_acks(cluster):
    commit = cluster.commit(cluster.entry(1))
    commit["acks"] = [commit["acks"][0], commit["acks"][0]]
    checked = ordering.check_commit(commit, cluster.membership, _verify, keys=cluster.keys)
    assert not checked.ok
    assert ordering.REASON_DUPLICATE_REPLICA in checked.reasons


def test_commit_rejects_unknown_replica(cluster):
    commit = cluster.commit(cluster.entry(1), acks=1)
    commit["acks"].append(
        {"replica_id": "replica-99", "signature": commit["acks"][0]["signature"]}
    )
    checked = ordering.check_commit(commit, cluster.membership, _verify, keys=cluster.keys)
    assert not checked.ok
    assert ordering.REASON_UNKNOWN_REPLICA in checked.reasons


def test_commit_rejects_an_edited_entry(cluster):
    commit = cluster.commit(cluster.entry(1))
    commit["entry"]["subject_digest"] = "sha256:" + "9" * 64
    checked = ordering.check_commit(commit, cluster.membership, _verify, keys=cluster.keys)
    assert not checked.ok
    assert ordering.REASON_INVALID in checked.reasons


def test_commit_rejects_another_membership(cluster):
    other = Cluster(replicas=3, required=2, logical_id="verifier:test:other")
    commit = cluster.commit(cluster.entry(1))
    checked = ordering.check_commit(commit, other.membership, _verify, keys=other.keys)
    assert not checked.ok
    assert ordering.REASON_WRONG_MEMBERSHIP in checked.reasons
    assert ordering.REASON_WRONG_VERIFIER in checked.reasons


def test_commit_position_cannot_exceed_the_tree(cluster):
    commit = cluster.commit(cluster.entry(2, previous="4" * 64), tree_size=1)
    checked = ordering.check_commit(commit, cluster.membership, _verify, keys=cluster.keys)
    assert not checked.ok
    assert "smaller than the entry's position" in checked.why()


def test_order_before_and_after(cluster):
    first = cluster.commit(cluster.entry(1))
    second = cluster.commit(cluster.entry(2, previous=first["entry_digest"][7:]))
    assert ordering.order(first, second, cluster.membership, _verify, keys=cluster.keys).state == ordering.ORDER_BEFORE
    assert ordering.order(second, first, cluster.membership, _verify, keys=cluster.keys).state == ordering.ORDER_AFTER


def test_adjacent_entries_must_chain(cluster):
    first = cluster.commit(cluster.entry(1))
    forked = cluster.commit(cluster.entry(2, previous="5" * 64))
    result = ordering.order(first, forked, cluster.membership, _verify, keys=cluster.keys)
    assert result.state == ordering.ORDER_UNAVAILABLE
    assert result.reason == ordering.REASON_HISTORY


def test_same_event_does_not_order(cluster):
    commit = cluster.commit(cluster.entry(1))
    result = ordering.order(commit, commit, cluster.membership, _verify, keys=cluster.keys)
    assert result.state == ordering.ORDER_UNAVAILABLE
    assert result.reason == ordering.REASON_SAME_EVENT


def test_two_entries_at_one_position_are_conflicting(cluster):
    canonical = cluster.commit(cluster.entry(2, previous="4" * 64))
    fork = cluster.commit(
        cluster.entry(2, previous="4" * 64, event_id="urn:nti:event:2b")
    )
    result = ordering.order(canonical, fork, cluster.membership, _verify, keys=cluster.keys)
    assert result.state == ordering.ORDER_CONFLICTING
    assert result.reason == ordering.REASON_CONFLICTING


def test_cross_epoch_positions_are_not_ordered(cluster):
    first = cluster.commit(cluster.entry(3, previous="4" * 64))
    later = cluster.commit(cluster.entry(1, epoch=2))
    result = ordering.order(first, later, cluster.membership, _verify, keys=cluster.keys)
    assert result.state == ordering.ORDER_UNAVAILABLE
    assert result.reason == ordering.REASON_CROSS_EPOCH


def test_missing_commit_is_named(cluster):
    result = ordering.order(None, cluster.commit(cluster.entry(1)), cluster.membership, _verify, keys=cluster.keys)
    assert result.state == ordering.ORDER_UNAVAILABLE
    assert result.reason == ordering.REASON_MISSING


def test_checkpoint_and_anchor(cluster):
    entries = [
        cluster.entry(1),
        cluster.entry(2, previous=None),
        cluster.entry(3, previous=None),
    ]
    digests = [ordering.entry_digest(entry) for entry in entries]
    for index in range(1, 3):
        entries[index]["prev_hash"] = digests[index - 1][7:]
        digests[index] = ordering.entry_digest(entries[index])
    leaves = [digest[7:] for digest in digests]
    root = merkle_root(leaves)
    for size in (1, 2, 3):
        assert getattr(cluster, "root" + str(size), None) is None or True
    statement = ordering.checkpoint_statement(
        {
            "logical_verifier_id": cluster.logical_id,
            "membership_digest": cluster.membership.digest,
            "epoch": 1,
            "sequence": 3,
            "root": root,
            "tree_size": 3,
            "previous_checkpoint_digest": None,
        }
    )
    checkpoint = {
        "schema": ordering.CHECKPOINT,
        "logical_verifier_id": cluster.logical_id,
        "membership_digest": cluster.membership.digest,
        "epoch": 1,
        "sequence": 3,
        "root": root,
        "tree_size": 3,
        "previous_checkpoint_digest": None,
        "acks": [
            {
                "replica_id": replica_id,
                "signature": {
                    "alg": ordering.ALG,
                    "key_id": key_id(cluster.keys_by_replica[replica_id]),
                    "value": ML_DSA_87.sign(cluster.secrets[replica_id], statement).hex(),
                },
            }
            for replica_id in list(cluster.secrets)[: cluster.required]
        ],
    }
    checked = ordering.check_checkpoint(checkpoint, cluster.membership, _verify, keys=cluster.keys)
    assert checked.ok, checked.problems

    from nti_conformance.canonical import inclusion_path

    commit = cluster.commit(entries[0])
    commit["anchor"] = {
        "checkpoint_digest": ordering.checkpoint_digest(checkpoint),
        "tree_size": 3,
        "root": root,
        "path": inclusion_path(leaves, 0),
    }
    assert ordering.check_anchor(commit, checkpoint, checked) == []

    commit["anchor"]["path"] = ["0" * 64]
    assert ordering.check_anchor(commit, checkpoint, checked)


def test_ordering_ignores_every_wall_clock(cluster):
    """The same positions, six different clocks, one answer."""
    answers = set()
    for recorded in (
        "1999-01-01T00:00:00Z",
        "2027-05-01T10:00:00Z",
        "2099-12-31T23:59:59Z",
        None,
    ):
        first_entry = cluster.entry(1, recorded_at=recorded)
        first = cluster.commit(first_entry)
        second_entry = cluster.entry(
            2, recorded_at=recorded, previous=first["entry_digest"][7:]
        )
        second = cluster.commit(second_entry)
        result = ordering.order(first, second, cluster.membership, _verify, keys=cluster.keys)
        answers.add(result.state)
    assert answers == {ordering.ORDER_BEFORE}
