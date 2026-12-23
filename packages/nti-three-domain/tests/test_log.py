"""The log, and what two receivers do when their histories disagree.

The log is the part of the receiver's memory that has an order. These tests
check the order is checkable (a chain), that it survives a peer sending the same
entries twice, and that a peer whose history differs is refused rather than
merged.
"""

from __future__ import annotations

import json

import pytest

from nti_domain import log, receipts, service, state, transport
from ube_foundation import PqcKeyPair


@pytest.fixture
def database(tmp_path):
    db = state.Database(tmp_path / "receiver" / "state.sqlite")
    yield db
    db.close()


def append(log_, receipt_id: str, *, verdict: str = "PASS") -> dict:
    return log_.append(
        receipt_id=receipt_id, receipt_digest="a" * 64, verdict=verdict,
        recorded_at="2026-12-22T09:00:00Z",
    )


def test_each_entry_names_the_one_before_it(database):
    log_ = log.AppendOnlyLog(database)
    first = append(log_, "r-1")
    second = append(log_, "r-2")
    assert first["sequence"] == 1 and first["prev_hash"] == log.GENESIS
    assert second["prev_hash"] == first["entry_hash"]
    assert log_.verify() == []
    assert log_.head()["entry_hash"] == second["entry_hash"]


def test_editing_an_entry_breaks_the_chain(database):
    log_ = log.AppendOnlyLog(database)
    append(log_, "r-1")
    append(log_, "r-2")
    database.execute(
        "UPDATE log_entries SET verdict = 'FAIL' WHERE sequence = 1"
    )
    failures = log_.verify()
    assert failures and "it claims" in failures[0]


def test_a_removed_entry_leaves_a_gap(database):
    log_ = log.AppendOnlyLog(database)
    for index in range(3):
        append(log_, f"r-{index}")
    database.execute("DELETE FROM log_entries WHERE sequence = 2")
    failures = log_.verify()
    assert any("gap" in failure or "names" in failure for failure in failures)


def test_replication_copies_the_chain_and_then_finds_nothing_to_do(database, tmp_path):
    peer_database = state.Database(tmp_path / "peer" / "state.sqlite")
    peer = log.AppendOnlyLog(peer_database)
    for index in range(3):
        append(peer, f"r-{index}")

    mine = log.AppendOnlyLog(database)
    answer = log.Replicator(peer).pull(mine)
    assert answer["accepted"] == 3 and answer["divergence"] is None
    assert mine.verify() == []
    assert mine.head()["entry_hash"] == peer.head()["entry_hash"]

    again = log.Replicator(peer).pull(mine)
    assert again["accepted"] == 0 and again["duplicates"] == 0
    peer_database.close()


def test_a_peer_with_a_different_history_is_refused(database, tmp_path):
    mine = log.AppendOnlyLog(database)
    append(mine, "r-1")

    theirs_database = state.Database(tmp_path / "theirs" / "state.sqlite")
    theirs = log.AppendOnlyLog(theirs_database)
    append(theirs, "r-1")
    append(theirs, "r-2")

    # Same sequence, different receipt, so the entry hashes differ.
    theirs_database.execute("UPDATE log_entries SET receipt_id = 'r-other' WHERE sequence = 1")
    theirs_database.execute(
        "UPDATE log_entries SET entry_hash = ? WHERE sequence = 1",
        (log.entry_hash(dict(theirs_database.query(
            "SELECT * FROM log_entries WHERE sequence = 1")[0])),),
    )

    outcome = mine.ingest(theirs.entries())
    assert outcome.divergence is not None
    assert outcome.divergence.sequence == 1
    assert mine.length() == 1, "nothing after the divergence is applied"


def test_an_entry_edited_in_flight_is_refused(database, tmp_path):
    mine = log.AppendOnlyLog(database)
    peer = log.AppendOnlyLog(state.Database(tmp_path / "peer" / "state.sqlite"))
    append(peer, "r-1")
    entries = peer.entries()
    entries[0]["verdict"] = "FAIL"
    with pytest.raises(log.LogError, match="does not hash to what it claims"):
        mine.ingest(entries)


def test_the_service_logs_an_acceptance_once(tmp_path):
    key = PqcKeyPair()
    import hashlib

    key_id = "sha256:" + hashlib.sha256(bytes.fromhex(key.public_key_hex())).hexdigest()
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "schema": "nti.receiver.policy/1", "policy_id": "log", "domain": "org-to-org",
        "trust_store": {"issuers": [{"issuer_id": "org:alpha", "keys": [
            {"key_id": key_id, "public_key": key.public_key_hex(), "status": "active"}]}]},
    }), encoding="utf-8")
    receipt = receipts.build(
        action=receipts.action(actor="org:alpha:gate", capability_id="contract:x",
                               capability_token_ref="tok-1", effect={"order_id": "ORD-1"},
                               signer_id="org:alpha"),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed", source_id="receiver",
            response={}, recorded_at="2026-12-22T09:00:00Z"),
        signing_key=key, receipt_id="rcpt-log", issued_at="2026-12-22T09:00:00Z",
    )
    document = transport.Bundle(
        domain="org-to-org", receipt=receipt, attachments={},
        created_at="2026-12-22T09:00:01Z", producer="org:alpha",
    ).as_dict()

    db = state.Database(tmp_path / "receiver" / "state.sqlite")
    try:
        adjudicator = service.EvidenceService(service.Receiver.load(policy), db)
        first = adjudicator.adjudicate(document).as_dict()
        second = adjudicator.adjudicate(document).as_dict()
        assert first["final_verdict"] == "PASS"
        assert second["duplicate"] is True
        assert adjudicator.log.length() == 1
        assert adjudicator.log.verify() == []
    finally:
        db.close()
