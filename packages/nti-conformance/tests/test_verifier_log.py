"""The reference replicated log: quorum, epochs, recovery, and fail-closed paths.

Every test here drives real replica directories on disk with real ML-DSA keys.
Replicas are broken by damaging their state, not by stubbing them, so the paths
under test are the paths an operator would hit.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from nti_conformance import ordering
from nti_conformance.canonical import key_id
from nti_conformance.verifier_log import LogError, ReplicatedLog


def _verify(alg, key, signature_hex, body):
    from dilithium_py.ml_dsa import ML_DSA_87

    if alg != ordering.ALG:
        return False
    try:
        return bool(ML_DSA_87.verify(key, body, bytes.fromhex(signature_hex)))
    except Exception:
        return False


@pytest.fixture()
def log(tmp_path: Path) -> ReplicatedLog:
    return ReplicatedLog.initialise(
        tmp_path / "log", "verifier:test:authz", ["replica-1", "replica-2", "replica-3"], 2
    )


def _keys(log: ReplicatedLog) -> dict[str, bytes]:
    return {replica.key_id: replica.public_key for replica in log.replicas.values()}


def _submit(log: ReplicatedLog, sequence: int, kind=ordering.KIND_REVOCATION_APPLIED) -> dict:
    return log.submit(
        kind=kind,
        event_id=f"urn:nti:event:{sequence}",
        record_digest="sha256:" + str(sequence) * 64,
        subject_digest="sha256:" + "a" * 64,
    )


def test_commit_carries_a_quorum_and_verifies(log: ReplicatedLog):
    commit = _submit(log, 1)
    assert commit["entry"]["sequence"] == 1
    assert len(commit["acks"]) == 3
    checked = ordering.check_commit(commit, log.membership, _verify, keys=_keys(log))
    assert checked.ok, checked.problems


def test_same_event_id_is_idempotent(log: ReplicatedLog):
    first = _submit(log, 1)
    again = log.submit(
        kind=ordering.KIND_REVOCATION_APPLIED,
        event_id="urn:nti:event:1",
        record_digest="sha256:" + "1" * 64,
        subject_digest="sha256:" + "a" * 64,
    )
    assert again["entry_digest"] == first["entry_digest"]
    assert again["entry"]["sequence"] == 1
    assert len(log.committed_prefix()) == 1


def test_event_id_cannot_be_reused_for_another_record(log: ReplicatedLog):
    _submit(log, 1)
    with pytest.raises(LogError) as raised:
        log.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id="urn:nti:event:1",
            record_digest="sha256:" + "f" * 64,
            subject_digest="sha256:" + "a" * 64,
        )
    assert raised.value.reason == "event_id_reuse"


def test_losing_quorum_stops_commits_without_exposing_one(log: ReplicatedLog):
    _submit(log, 1)
    for replica_id in ("replica-2", "replica-3"):
        (log.directory / "replicas" / replica_id / "log.jsonl").unlink()
        (log.directory / "replicas" / replica_id / "signed.json").write_text("{}", encoding="utf-8")
    with pytest.raises(LogError) as raised:
        _submit(log, 2)
    assert raised.value.reason == "quorum_unavailable"
    # The single replica that did accept is not a commit.
    assert len(log.committed_prefix()) == 1
    assert log.health()["ordering_ready"] is False


def test_restart_continues_the_sequence(log: ReplicatedLog):
    _submit(log, 1)
    reopened = ReplicatedLog.load(log.directory)
    second = _submit(reopened, 2)
    assert second["entry"]["sequence"] == 2
    assert second["entry"]["prev_hash"] == reopened.committed_prefix()[0]["entry_digest"][7:]


def test_recovery_repairs_a_replica_that_lost_its_log(log: ReplicatedLog):
    _submit(log, 1)
    _submit(log, 2)
    replica = log.replicas["replica-3"]
    replica.log_path.unlink()
    replica.signed_path.write_text("{}", encoding="utf-8")
    report = log.recover()
    assert report["ok"], report
    assert any(item.startswith("replica-3") for item in report["repaired"])
    assert len(replica.entries()) == 2


def test_a_forked_replica_is_reported_not_ignored(log: ReplicatedLog):
    _submit(log, 1)
    _submit(log, 2)
    replica = log.replicas["replica-3"]
    lines = replica.log_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["entry"]["event_id"] = "urn:nti:event:forged"
    record["entry_digest"] = ordering.entry_digest(record["entry"])
    lines[0] = json.dumps(record, sort_keys=True)
    replica.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = log.recover()
    assert not report["ok"]
    assert any("replica-3" in item for item in report["divergence"])


def test_checkpoint_chains_and_refuses_an_empty_log(log: ReplicatedLog):
    with pytest.raises(LogError):
        log.checkpoint()
    _submit(log, 1)
    first = log.checkpoint()
    assert first["previous_checkpoint_digest"] is None
    _submit(log, 2)
    second = log.checkpoint()
    assert second["previous_checkpoint_digest"] == ordering.checkpoint_digest(first)
    checked = ordering.check_checkpoint(second, log.membership, _verify, keys=_keys(log))
    assert checked.ok, checked.problems


def test_anchor_places_an_entry_in_the_checkpoint(log: ReplicatedLog):
    _submit(log, 1)
    _submit(log, 2)
    checkpoint = log.checkpoint()
    anchor = log.inclusion_anchor(1, checkpoint)
    commit = log.commit_at(1)
    commit["anchor"] = anchor
    checked = ordering.check_checkpoint(checkpoint, log.membership, _verify, keys=_keys(log))
    assert ordering.check_anchor(commit, checkpoint, checked) == []
    commit["anchor"]["path"] = ["0" * 64]
    assert ordering.check_anchor(commit, checkpoint, checked)


def test_epoch_change_requires_a_closed_epoch(log: ReplicatedLog):
    _submit(log, 1)
    with pytest.raises(LogError) as raised:
        log.advance_epoch(2)
    assert raised.value.reason == "checkpoint_required"
    log.checkpoint()
    assert log.advance_epoch(2)["epoch"] == 2
    assert ReplicatedLog.load(log.directory).epoch == 2


def test_positions_in_different_epochs_are_not_ordered(log: ReplicatedLog):
    first = _submit(log, 1)
    log.checkpoint()
    log.advance_epoch(2)
    second = _submit(log, 2, kind=ordering.KIND_AUTHORIZATION_DECISION)
    result = ordering.order(first, second, log.membership, _verify, keys=_keys(log))
    assert result.state == ordering.ORDER_UNAVAILABLE
    assert result.reason == ordering.REASON_CROSS_EPOCH


def test_concurrent_submissions_get_distinct_positions(log: ReplicatedLog):
    results: list[dict] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def submit(index: int) -> None:
        try:
            commit = log.submit(
                kind=ordering.KIND_REVOCATION_APPLIED,
                event_id=f"urn:nti:event:concurrent-{index}",
                record_digest="sha256:" + f"{index:x}".rjust(64, "0"),
                subject_digest="sha256:" + "a" * 64,
            )
        except Exception as exc:  # pragma: no cover - surfaced by the assertion
            with lock:
                errors.append(exc)
            return
        with lock:
            results.append(commit)

    threads = [threading.Thread(target=submit, args=(index,)) for index in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    positions = sorted(commit["entry"]["sequence"] for commit in results)
    assert positions == [1, 2, 3, 4]
    assert len(log.committed_prefix()) == 4


def test_health_reports_liveness_separately_from_ordering_readiness(log: ReplicatedLog):
    _submit(log, 1)
    health = log.health()
    assert health["live"] is True
    assert health["ordering_ready"] is True
    assert health["clock_independent"] is True
    assert health["committed_sequence"] == 1
    for replica_id in ("replica-1", "replica-2"):
        (log.directory / "replicas" / replica_id / "log.jsonl").unlink()
    assert log.health()["ordering_ready"] is False
