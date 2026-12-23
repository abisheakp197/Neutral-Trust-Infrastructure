"""The receiver's memory, in SQLite."""

from __future__ import annotations

import copy

import pytest

from nti_domain import receipts, state
from ube_foundation import PqcKeyPair

KEY = PqcKeyPair()


def receipt(receipt_id: str = "rcpt-1", effect: dict | None = None) -> dict:
    return receipts.build(
        action=receipts.action(
            actor="org:alpha:gate", capability_id="contract:x", capability_token_ref="tok-1",
            effect=effect or {"order_id": "ORD-1"}, signer_id="org:alpha",
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed", source_id="s",
            response={}, recorded_at="2026-12-22T09:00:00Z",
        ),
        signing_key=KEY,
        receipt_id=receipt_id,
        issued_at="2026-12-22T09:00:00Z",
    )


@pytest.fixture
def database(tmp_path):
    with state.Database(tmp_path / "state.db") as db:
        yield db


def test_a_receipt_seen_for_the_first_time_is_not_a_replay(database):
    store = state.SqliteReplayStore(database)
    assert store.check(receipt()).outcome == "first_seen"


def test_a_remembered_receipt_is_a_replay(database):
    # The digest covers the signature, and ML-DSA signing is randomised, so the
    # same receipt has to be the same bytes, not merely the same fields.
    store = state.SqliteReplayStore(database)
    original = receipt()
    store.remember(original)
    assert store.check(copy.deepcopy(original)).outcome == "replay"


def test_the_same_id_with_different_bytes_is_id_reuse(database):
    store = state.SqliteReplayStore(database)
    store.remember(receipt(effect={"order_id": "ORD-1"}))
    assert store.check(receipt(effect={"order_id": "ORD-2"})).outcome == "id_reuse"


def test_the_memory_survives_a_restart(tmp_path):
    path = tmp_path / "state.db"
    original = receipt()
    with state.Database(path) as db:
        state.SqliteReplayStore(db).remember(original)
    with state.Database(path) as db:
        assert state.SqliteReplayStore(db).check(original).outcome == "replay"


def test_an_unknown_replay_policy_is_refused(database):
    with pytest.raises(ValueError, match="replay policy"):
        state.SqliteReplayStore(database, policy="forget")


def test_an_authorisation_can_be_consumed_once(database):
    ledger = state.AuthorizationLedger(database)
    assert ledger.consume("sha256:" + "a" * 64) is True
    assert ledger.consume("sha256:" + "a" * 64) is False
    assert ledger.used() == ("sha256:" + "a" * 64,)


def test_a_request_is_served_once(database):
    ledger = state.RequestLedger(database)
    assert ledger.record("req-1", receipt_id="rcpt-1", result={"units": 2400}) is True
    assert ledger.record("req-1", receipt_id="rcpt-2", result={"units": 2400}) is False
    assert ledger.lookup("req-1")["receipt_id"] == "rcpt-1"
    assert ledger.lookup("req-1")["result"] == {"units": 2400}
    assert ledger.lookup("req-2") is None


def test_reports_are_kept_and_queryable(database):
    store = state.ReportStore(database)
    store.put("bundle-1", {"final_verdict": "PASS", "receipt_id": "rcpt-1"})
    store.put("bundle-2", {"final_verdict": "FAIL", "receipt_id": "rcpt-1"})
    assert store.get("bundle-1")["final_verdict"] == "PASS"
    assert len(store.by_receipt("rcpt-1")) == 2
    assert store.counts() == {"PASS": 1, "FAIL": 1}
    assert store.get("bundle-9") is None


def test_a_database_from_a_future_schema_is_refused(tmp_path):
    path = tmp_path / "state.db"
    with state.Database(path) as db:
        db.execute("UPDATE meta SET value = '99' WHERE name = 'schema_version'")
    with pytest.raises(state.StateError, match="schema"):
        state.Database(path)


def test_two_threads_racing_for_one_authorisation_yield_one_winner(database):
    import threading

    ledger = state.AuthorizationLedger(database)
    results: list[bool] = []
    barrier = threading.Barrier(8)

    def attempt():
        barrier.wait()
        results.append(ledger.consume("sha256:" + "b" * 64))

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
