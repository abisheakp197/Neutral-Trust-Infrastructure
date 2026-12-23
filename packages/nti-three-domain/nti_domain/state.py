"""Persistent receiver state, in SQLite.

A receiver has to remember four things across restarts, and none of them may
live with the producer:

    receipts it has already acted on       (replay)
    authorisations it has already consumed (single use)
    service requests it has already served (idempotency)
    verdicts it has already issued         (the audit trail)

The JSON files in the demonstrations are fine for one process and one run. A
service needs something that survives a restart, tolerates two threads, and can
be queried. That is what this module is: no ORM, no server, one file.

What it is not: consensus. `Database` is one file on one host, and two receivers
with two files will each accept the same receipt once. `PostgresDatabase` in
`state_postgres.py` puts the same statements and the same
`INSERT ... ON CONFLICT DO NOTHING` check in front of a server two receivers can
share, so the check is decided by one row in one table rather than by two
independent files. That closes "two nodes each accept it once" for the state
they share. It does not make the two receivers agree on anything else, and it is
not a log.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS seen_receipts (
    receipt_id TEXT PRIMARY KEY,
    digest     TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    domain     TEXT
);
CREATE TABLE IF NOT EXISTS used_authorizations (
    authorization_id TEXT PRIMARY KEY,
    receipt_id       TEXT,
    used_at          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS served_requests (
    request_id TEXT PRIMARY KEY,
    receipt_id TEXT NOT NULL,
    result     TEXT NOT NULL,
    served_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    bundle_id TEXT PRIMARY KEY,
    receipt_id TEXT,
    verdict    TEXT NOT NULL,
    report     TEXT NOT NULL,
    issued_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_receipt ON reports(receipt_id);
CREATE TABLE IF NOT EXISTS log_entries (
    sequence        INTEGER PRIMARY KEY,
    entry_hash      TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    receipt_id      TEXT NOT NULL,
    receipt_digest  TEXT NOT NULL,
    verdict         TEXT NOT NULL,
    recorded_at     TEXT NOT NULL
);
"""


class StateError(RuntimeError):
    pass


class Database:
    """One connection, one lock, one file.

    `check_same_thread=False` plus an explicit lock is deliberate: the HTTP
    service serves requests on several threads, and SQLite's default mode would
    either refuse them or serialise them badly.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(
            self.path, check_same_thread=False, isolation_level=None, timeout=30
        )
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.executescript(SCHEMA)
            current = self._connection.execute(
                "SELECT value FROM meta WHERE name='schema_version'"
            ).fetchone()
            if current is None:
                self._connection.execute(
                    "INSERT INTO meta (name, value) VALUES ('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif int(current["value"]) != SCHEMA_VERSION:
                raise StateError(
                    f"{self.path} is schema {current['value']}, this build expects {SCHEMA_VERSION}"
                )

    # -- plumbing ---------------------------------------------------------

    def execute(self, sql: str, parameters: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._connection.execute(sql, tuple(parameters))

    def query(self, sql: str, parameters: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._connection.execute(sql, tuple(parameters)))

    def claim_lock(self):
        """Serialise read-then-write sequences such as appending to the log.

        One file, one process: the thread lock is the whole story, which is why
        the log's own docstring says two writers on two hosts need the shared
        backend.
        """
        return self._lock

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


class SqliteReplayStore:
    """The receiver's memory of receipts, with the interface `verify` expects."""

    def __init__(self, database: Database, policy: str = "reject"):
        from .replay import POLICIES

        if policy not in POLICIES:
            raise ValueError(f"replay policy {policy!r} is not one of {POLICIES}")
        self.database = database
        self.policy = policy

    def check(self, receipt: dict):
        from .replay import FIRST_SEEN, ID_REUSE, REPLAY, Observation, digest_of

        receipt_id = receipt.get("receipt_id")
        if not isinstance(receipt_id, str) or not receipt_id:
            raise ValueError("a receipt without a receipt_id cannot be checked for replay")
        digest = digest_of(receipt)
        row = self.database.query(
            "SELECT digest FROM seen_receipts WHERE receipt_id = ?", (receipt_id,)
        )
        if not row:
            return Observation(FIRST_SEEN, digest, digest)
        previous = row[0]["digest"]
        if previous == digest:
            return Observation(REPLAY, previous, digest)
        return Observation(ID_REUSE, previous, digest)

    def claim(self, receipt: dict, *, at: str | None = None, domain: str | None = None):
        """Try to be the receiver that first accepts this receipt, atomically.

        `check` then `remember` is two steps, and two receivers sharing a
        database can both pass the check before either writes. The insert is the
        decision: it either creates the row or it does not, and the answer to
        "did I win?" is the row count, not a comparison made earlier.
        """
        from .replay import ID_REUSE, REPLAY, FIRST_SEEN, Observation, digest_of

        receipt_id = receipt.get("receipt_id")
        if not isinstance(receipt_id, str) or not receipt_id:
            raise ValueError("a receipt without a receipt_id cannot be claimed")
        digest = digest_of(receipt)
        cursor = self.database.execute(
            "INSERT INTO seen_receipts (receipt_id, digest, first_seen, domain) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(receipt_id) DO NOTHING",
            (receipt_id, digest, at or _now(), domain),
        )
        if cursor.rowcount == 1:
            return Observation(FIRST_SEEN, digest, digest)
        row = self.database.query(
            "SELECT digest FROM seen_receipts WHERE receipt_id = ?", (receipt_id,)
        )
        previous = row[0]["digest"] if row else digest
        outcome = REPLAY if previous == digest else ID_REUSE
        return Observation(outcome, previous, digest)

    def remember(self, receipt: dict, *, at: str | None = None, domain: str | None = None) -> None:
        from .replay import digest_of

        self.database.execute(
            "INSERT INTO seen_receipts (receipt_id, digest, first_seen, domain) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(receipt_id) DO NOTHING",
            (receipt["receipt_id"], digest_of(receipt), at or _now(), domain),
        )

    def save(self) -> None:
        """Nothing to flush: every write is committed as it happens."""


class AuthorizationLedger:
    """Which authorisations this receiver has already consumed."""

    def __init__(self, database: Database):
        self.database = database

    def used(self) -> tuple[str, ...]:
        return tuple(row["authorization_id"] for row in self.database.query(
            "SELECT authorization_id FROM used_authorizations ORDER BY used_at"
        ))

    def is_used(self, authorization_id: str) -> bool:
        return bool(self.database.query(
            "SELECT 1 FROM used_authorizations WHERE authorization_id = ?", (authorization_id,)
        ))

    def consume(self, authorization_id: str, *, receipt_id: str | None = None,
                at: str | None = None) -> bool:
        """Mark as used. Returns False if it was already used.

        The insert is the check: two threads racing on the same authorisation
        both call this, and exactly one of them gets True.
        """
        cursor = self.database.execute(
            "INSERT INTO used_authorizations (authorization_id, receipt_id, used_at) "
            "VALUES (?, ?, ?) ON CONFLICT(authorization_id) DO NOTHING",
            (authorization_id, receipt_id, at or _now()),
        )
        return cursor.rowcount == 1


class RequestLedger:
    """Idempotency for service requests: one job per request id."""

    def __init__(self, database: Database):
        self.database = database

    def lookup(self, request_id: str) -> dict | None:
        rows = self.database.query(
            "SELECT receipt_id, result, served_at FROM served_requests WHERE request_id = ?",
            (request_id,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "request_id": request_id,
            "receipt_id": row["receipt_id"],
            "result": json.loads(row["result"]),
            "served_at": row["served_at"],
        }

    def record(self, request_id: str, *, receipt_id: str, result: Any,
               at: str | None = None) -> bool:
        """Claim the request. False means somebody else already claimed it."""
        cursor = self.database.execute(
            "INSERT INTO served_requests (request_id, receipt_id, result, served_at) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(request_id) DO NOTHING",
            (request_id, receipt_id, json.dumps(result, sort_keys=True), at or _now()),
        )
        return cursor.rowcount == 1


class ReportStore:
    """Every verdict this receiver has issued, kept for audit."""

    def __init__(self, database: Database):
        self.database = database

    def put(self, bundle_id: str, report: dict, *, issued_at: str | None = None) -> None:
        self.database.execute(
            "INSERT INTO reports (bundle_id, receipt_id, verdict, report, issued_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(bundle_id) DO UPDATE SET "
            "verdict=excluded.verdict, report=excluded.report",
            (
                bundle_id,
                report.get("receipt_id"),
                report.get("final_verdict", "UNKNOWN"),
                json.dumps(report, sort_keys=True),
                issued_at or _now(),
            ),
        )

    def get(self, bundle_id: str) -> dict | None:
        rows = self.database.query(
            "SELECT report FROM reports WHERE bundle_id = ?", (bundle_id,)
        )
        return json.loads(rows[0]["report"]) if rows else None

    def by_receipt(self, receipt_id: str) -> list[dict]:
        rows = self.database.query(
            "SELECT report FROM reports WHERE receipt_id = ? ORDER BY issued_at", (receipt_id,)
        )
        return [json.loads(row["report"]) for row in rows]

    def counts(self) -> dict[str, int]:
        return {
            row["verdict"]: row["n"]
            for row in self.database.query(
                "SELECT verdict, COUNT(*) AS n FROM reports GROUP BY verdict"
            )
        }


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
