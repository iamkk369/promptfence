"""SQLite schema and connection management for the audit log.

The audit store is application-controlled SQLite.  It is not immutable,
tamper-proof, or cryptographically protected evidence; it provides durable
application audit records for inspection and testing.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from app.audit.errors import AuditPersistenceError

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    invocation_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    source_type TEXT,
    trust_level TEXT,
    source_id TEXT,
    tool_name TEXT,
    operation TEXT,
    policy_decision TEXT,
    policy_reason_code TEXT,
    policy_id TEXT,
    approval_id TEXT,
    approval_state TEXT,
    execution_outcome TEXT,
    error_classification TEXT,
    details_json TEXT NOT NULL
);
"""

_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_audit_correlation_time
    ON audit_events(correlation_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_event_type_time
    ON audit_events(event_type, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_tool_time
    ON audit_events(tool_name, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp
    ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_approval
    ON audit_events(approval_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_audit_approval_event
    ON audit_events(approval_id, event_type)
    WHERE approval_id IS NOT NULL
      AND event_type IN (
          'APPROVAL_REQUIRED',
          'APPROVAL_APPROVED',
          'APPROVAL_REJECTED',
          'APPROVAL_EXPIRED',
          'TOOL_EXECUTION_STARTED',
          'TOOL_EXECUTION_SUCCEEDED',
          'TOOL_EXECUTION_FAILED'
      );
"""


def connect(db_path: str) -> sqlite3.Connection:
    """Open a constrained SQLite connection.

    The caller owns the connection and must close it.  Writes use explicit
    transactions in the repository.
    """
    try:
        Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise AuditPersistenceError("audit database directory is unavailable") from exc
    try:
        conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    except sqlite3.Error as exc:
        raise AuditPersistenceError("audit database could not be opened") from exc
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
    except sqlite3.Error as exc:
        conn.close()
        raise AuditPersistenceError("audit database configuration failed") from exc
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a write transaction, rolling back on any exception."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def initialize_schema(db_path: str) -> None:
    """Create the audit schema and indexes if they do not exist."""
    conn = connect(db_path)
    try:
        conn.executescript(_SCHEMA)
        conn.executescript(_INDEXES)
        conn.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)}")
    except sqlite3.Error as exc:
        raise AuditPersistenceError("audit schema initialization failed") from exc
    finally:
        conn.close()