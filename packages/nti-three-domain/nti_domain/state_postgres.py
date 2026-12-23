"""The same receiver state in PostgreSQL, for two receivers instead of one.

`state.py` keeps replay, authorisation consumption, served requests and reports
in one SQLite file. That is a single-node store by construction: two receivers
with two files each accept the same receipt once, and no amount of locking in
either file changes that.

This module supplies a second implementation of the same three methods
(`execute`, `query`, `close`) over one PostgreSQL database, so the stores in
`state.py` run unchanged and the decision "has this been seen?" is made by one
row in one shared table. The insert is still the check:

    INSERT ... ON CONFLICT (receipt_id) DO NOTHING   -> rowcount 0 or 1

PostgreSQL decides that atomically for every connection that reaches it, so two
receivers on two hosts get exactly one winner per receipt.

What this is not: a distributed log, consensus, or a guarantee that two
receivers agree about anything they do not both write here. It is one shared
table, and the limits are stated rather than implied.
"""

from __future__ import annotations

import threading
from typing import Any, Iterable

SCHEMA_VERSION = 1

# The same DDL as SQLite, statement by statement. `executescript` has no
# PostgreSQL equivalent, and `INTEGER PRIMARY KEY` does not exist, so the tables
# are declared explicitly here rather than rewritten at runtime.
SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS meta (
        name  TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS seen_receipts (
        receipt_id TEXT PRIMARY KEY,
        digest     TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        domain     TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS used_authorizations (
        authorization_id TEXT PRIMARY KEY,
        receipt_id       TEXT,
        used_at          TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS served_requests (
        request_id TEXT PRIMARY KEY,
        receipt_id TEXT NOT NULL,
        result     TEXT NOT NULL,
        served_at  TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS reports (
        bundle_id  TEXT PRIMARY KEY,
        receipt_id TEXT,
        verdict    TEXT NOT NULL,
        report     TEXT NOT NULL,
        issued_at  TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS reports_receipt ON reports(receipt_id)",
    """CREATE TABLE IF NOT EXISTS log_entries (
        sequence        INTEGER PRIMARY KEY,
        entry_hash      TEXT NOT NULL,
        prev_hash       TEXT NOT NULL,
        receipt_id      TEXT NOT NULL,
        receipt_digest  TEXT NOT NULL,
        verdict         TEXT NOT NULL,
        recorded_at     TEXT NOT NULL
    )""",
)


class PostgresError(RuntimeError):
    pass


class PostgresDatabase:
    """One connection to a shared database, with the interface the stores use.

    `?` placeholders are what the stores in `state.py` write, because that is
    SQLite's spelling. They are translated here, in one place, so there is one
    set of statements rather than two that can drift.
    """

    def __init__(self, dsn: str, *, schema: str | None = None, connect_timeout: int = 10):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as error:  # pragma: no cover - optional dependency
            raise PostgresError(
                "psycopg is not installed, so no PostgreSQL database can be reached. "
                "Install psycopg[binary] to use this backend."
            ) from error
        self._psycopg = psycopg
        self.dsn = dsn
        self._lock = threading.RLock()
        self._connection = psycopg.connect(
            dsn, autocommit=True, row_factory=dict_row, connect_timeout=connect_timeout
        )
        if schema:
            cursor = self._connection.cursor()
            cursor.execute(f"SET search_path TO {schema}")
            cursor.close()
        with self._lock:
            # Two receivers starting at once both run this DDL, and PostgreSQL's
            # CREATE TABLE IF NOT EXISTS is not safe under concurrency: both can
            # pass the check and one gets a duplicate type. An advisory lock on
            # the schema name serialises it, which is the smallest thing that
            # makes a cold start from two hosts work.
            lock_name = schema or "public"
            self._connection.execute("SELECT pg_advisory_lock(hashtext(%s))", (lock_name,))
            try:
                for statement in SCHEMA_STATEMENTS:
                    self._connection.execute(statement)
                row = self._connection.execute(
                    "SELECT value FROM meta WHERE name='schema_version'"
                ).fetchone()
                if row is None:
                    self._connection.execute(
                        "INSERT INTO meta (name, value) VALUES ('schema_version', %s) "
                        "ON CONFLICT (name) DO NOTHING",
                        (str(SCHEMA_VERSION),),
                    )
                elif int(row["value"]) != SCHEMA_VERSION:
                    raise PostgresError(
                        f"the database is schema {row['value']}, this build expects {SCHEMA_VERSION}"
                    )
            finally:
                self._connection.execute(
                    "SELECT pg_advisory_unlock(hashtext(%s))", (lock_name,)
                )

    @staticmethod
    def translate(sql: str) -> str:
        return sql.replace("?", "%s")

    def execute(self, sql: str, parameters: Iterable[Any] = ()):
        with self._lock:
            return self._connection.execute(self.translate(sql), tuple(parameters))

    def query(self, sql: str, parameters: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            return list(self._connection.execute(self.translate(sql), tuple(parameters)))

    class _AdvisoryLock:
        """A session-level advisory lock, so the holder is one connection."""

        def __init__(self, database, name: str):
            self.database = database
            self.name = name

        def __enter__(self):
            self.database.execute("SELECT pg_advisory_lock(hashtext(%s))", (self.name,))
            return self

        def __exit__(self, *exc_info):
            try:
                self.database.execute("SELECT pg_advisory_unlock(hashtext(%s))", (self.name,))
            except Exception:
                pass

    def claim_lock(self, name: str = "nti-log"):
        """A lock two hosts can both respect, because the server holds it."""
        return self._AdvisoryLock(self, name)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "PostgresDatabase":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
