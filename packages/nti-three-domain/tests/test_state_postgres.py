"""Two receivers, one shared store: exactly one of them accepts a receipt.

The SQLite store cannot do this, by construction: two files are two memories.
These tests run against a real PostgreSQL server, use the service the receiver
actually runs, and race two of them from separate processes so the winner is
decided by the server rather than by a thread lock in one interpreter.

Skipped when no server is reachable, and skipped loudly: a test that silently
passes without touching the thing it names is worse than no test.
"""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import uuid

import pytest

from nti_domain import receipts, service, state, state_postgres, transport
from ube_foundation import PqcKeyPair

DSN = os.environ.get("NTI_POSTGRES_DSN", "postgresql://nti:nti@127.0.0.1:5432/nti")


def server_available() -> bool:
    try:
        import psycopg
    except ImportError:
        return False
    try:
        with psycopg.connect(DSN, connect_timeout=3):
            return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not server_available(),
    reason=f"no PostgreSQL server at {DSN}; set NTI_POSTGRES_DSN to point at one",
)


@pytest.fixture
def schema():
    """A private schema per test, so tests do not see each other's rows."""
    import psycopg

    name = "test_" + uuid.uuid4().hex[:12]
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {name}")
    yield name
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(f"DROP SCHEMA {name} CASCADE")


def database(schema_name: str) -> state_postgres.PostgresDatabase:
    return state_postgres.PostgresDatabase(DSN, schema=schema_name)


def key_id_of(key) -> str:
    return "sha256:" + hashlib.sha256(bytes.fromhex(key.public_key_hex())).hexdigest()


def policy_file(tmp_path, key, *, name="policy.json"):
    path = tmp_path / name
    path.write_text(json.dumps({
        "schema": "nti.receiver.policy/1",
        "policy_id": "shared",
        "domain": "org-to-org",
        "trust_store": {"issuers": [{
            "issuer_id": "org:alpha",
            "keys": [{"key_id": key_id_of(key), "public_key": key.public_key_hex(),
                      "status": "active"}],
        }]},
    }), encoding="utf-8")
    return path


def make_bundle(key, *, receipt_id: str, order: str = "ORD-1") -> dict:
    receipt = receipts.build(
        action=receipts.action(
            actor="org:alpha:gate", capability_id="contract:x", capability_token_ref="tok-1",
            effect={"order_id": order, "units": 24}, signer_id="org:alpha",
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed", source_id="receiver",
            response={}, recorded_at="2026-12-22T09:00:00Z",
        ),
        signing_key=key, receipt_id=receipt_id, issued_at="2026-12-22T09:00:00Z",
    )
    bundle = transport.Bundle(
        domain="org-to-org", receipt=receipt, attachments={},
        created_at="2026-12-22T09:00:01Z", producer="org:alpha",
    )
    return bundle.as_dict()


def test_the_stores_run_unchanged_against_postgres(schema):
    db = database(schema)
    try:
        ledger = state.AuthorizationLedger(db)
        assert ledger.consume("sha256:one") is True
        assert ledger.consume("sha256:one") is False
        assert ledger.used() == ("sha256:one",)

        replay = state.SqliteReplayStore(db, policy="reject")
        receipt = {"receipt_id": "r-1", "action": {}, "signature": {"value": "00"}}
        assert replay.check(receipt).outcome == "first_seen"
        replay.remember(receipt, at="2026-12-22T09:00:00Z", domain="org-to-org")
        assert replay.check(receipt).outcome == "replay"

        requests = state.RequestLedger(db)
        assert requests.record("req-1", receipt_id="r-1", result={"ok": True}) is True
        assert requests.record("req-1", receipt_id="r-1", result={"ok": True}) is False
        assert requests.lookup("req-1") is not None

        reports = state.ReportStore(db)
        reports.put("bundle-1", {"final_verdict": "PASS"}, issued_at="2026-12-22T09:00:02Z")
        assert reports.get("bundle-1")["final_verdict"] == "PASS"
    finally:
        db.close()


def _accept(dsn: str, schema_name: str, policy: str, document: dict, start, queue) -> None:
    """One receiver, in its own process, waiting for the starting gun."""
    try:
        db = state_postgres.PostgresDatabase(dsn, schema=schema_name)
    except Exception as error:  # a child that dies silently looks like a timeout
        queue.put(("error", f"{type(error).__name__}: {error}"))
        return
    try:
        adjudicator = service.EvidenceService(
            service.Receiver.load(policy), db, workdir=os.path.dirname(policy)
        )
        start.wait()
        answer = adjudicator.adjudicate(document).as_dict()
        queue.put((answer["final_verdict"], answer.get("duplicate", False)))
    except Exception as error:
        queue.put(("error", f"{type(error).__name__}: {error}"))
    finally:
        db.close()


def test_two_processes_accept_a_receipt_exactly_once(tmp_path, schema):
    key = PqcKeyPair()
    policy = policy_file(tmp_path, key)
    document = make_bundle(key, receipt_id="rcpt-race")

    context = multiprocessing.get_context("spawn")
    start = context.Event()
    queue = context.Queue()
    processes = [
        context.Process(
            target=_accept, args=(DSN, schema, str(policy), document, start, queue)
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    start.set()
    answers = [queue.get(timeout=120) for _ in processes]
    for process in processes:
        process.join(timeout=120)

    verdicts = sorted(answer[0] for answer in answers)
    # Exactly one receiver accepts. The other is the replay the replay store
    # refuses, or the duplicate that reports the verdict already issued -- which
    # of the two depends on whether it read the row before or after the write.
    assert verdicts.count("PASS") == 1, answers
    assert verdicts[1] in ("FAIL", "PASS"), answers
    refused = [answer for answer in answers if answer[0] != "PASS"] or [
        answer for answer in answers if answer[1]
    ]
    assert refused, answers


def test_the_shared_table_holds_one_row_per_receipt(tmp_path, schema):
    key = PqcKeyPair()
    policy = policy_file(tmp_path, key)
    document = make_bundle(key, receipt_id="rcpt-once")

    first = database(schema)
    second = database(schema)
    try:
        for db, workdir in ((first, tmp_path / "a"), (second, tmp_path / "b")):
            adjudicator = service.EvidenceService(
                service.Receiver.load(policy), db, workdir=workdir
            )
            answer = adjudicator.adjudicate(document).as_dict()
            assert answer["final_verdict"] == "PASS"
        rows = first.query("SELECT receipt_id FROM seen_receipts")
        assert len(rows) == 1
    finally:
        first.close()
        second.close()
