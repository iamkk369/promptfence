"""SQLite persistence for audit events.

All SQL is parameterized.  Writes use a single immediate transaction so a
batch of related events either commits together or not at all.  Reads are
ordered by UTC timestamp and insertion sequence.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any, Iterable, Sequence

from app.audit.db import connect, initialize_schema, transaction
from app.audit.errors import AuditPersistenceError
from app.audit.models import (
    AuditEvent,
    AuditEventType,
    ExecutionOutcome,
    format_timestamp,
    parse_timestamp,
)

_COLUMNS = (
    "event_id",
    "correlation_id",
    "invocation_id",
    "event_type",
    "timestamp",
    "source_type",
    "trust_level",
    "source_id",
    "tool_name",
    "operation",
    "policy_decision",
    "policy_reason_code",
    "policy_id",
    "approval_id",
    "approval_state",
    "execution_outcome",
    "error_classification",
    "details_json",
)

_INSERT_SQL = (
    "INSERT INTO audit_events ("
    + ",".join(_COLUMNS)
    + ") VALUES ("
    + ",".join("?" for _ in _COLUMNS)
    + ")"
)


def _row_to_event(row: sqlite3.Row) -> AuditEvent:
    try:
        event_type = AuditEventType(row["event_type"])
        outcome = (
            ExecutionOutcome(row["execution_outcome"])
            if row["execution_outcome"] is not None
            else None
        )
        details = json.loads(row["details_json"])
        if not isinstance(details, dict):
            raise ValueError("details is not an object")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise AuditPersistenceError("audit event record is corrupt") from exc
    return AuditEvent(
        event_id=row["event_id"],
        correlation_id=row["correlation_id"],
        invocation_id=row["invocation_id"],
        event_type=event_type,
        timestamp=parse_timestamp(row["timestamp"]),
        source_type=row["source_type"],
        trust_level=row["trust_level"],
        source_id=row["source_id"],
        tool_name=row["tool_name"],
        operation=row["operation"],
        policy_decision=row["policy_decision"],
        policy_reason_code=row["policy_reason_code"],
        policy_id=row["policy_id"],
        approval_id=row["approval_id"],
        approval_state=row["approval_state"],
        execution_outcome=outcome,
        error_classification=row["error_classification"],
        details=details,
    )


def _event_params(event: AuditEvent) -> tuple[Any, ...]:
    return (
        event.event_id,
        event.correlation_id,
        event.invocation_id,
        event.event_type.value,
        format_timestamp(event.timestamp),
        event.source_type,
        event.trust_level,
        event.source_id,
        event.tool_name,
        event.operation,
        event.policy_decision,
        event.policy_reason_code,
        event.policy_id,
        event.approval_id,
        event.approval_state,
        event.execution_outcome.value if event.execution_outcome else None,
        event.error_classification,
        json.dumps(event.details, separators=(",", ":"), sort_keys=True, allow_nan=False),
    )


class AuditRepository:
    """Low-level SQLite access, isolated from policy and approval logic."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def initialize(self) -> None:
        initialize_schema(self.db_path)

    def insert_many(self, events: Sequence[AuditEvent]) -> list[AuditEvent]:
        if not events:
            return []
        conn = connect(self.db_path)
        try:
            with transaction(conn):
                conn.executemany(_INSERT_SQL, [_event_params(event) for event in events])
        except sqlite3.Error as exc:
            raise AuditPersistenceError("audit event write failed") from exc
        finally:
            conn.close()
        return list(events)

    def get(self, event_id: str) -> AuditEvent | None:
        conn = connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT " + ",".join(_COLUMNS) + " FROM audit_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            raise AuditPersistenceError("audit event read failed") from exc
        finally:
            conn.close()
        return _row_to_event(row) if row is not None else None

    def _where(
        self,
        *,
        correlation_id: str | None,
        event_types: Iterable[str],
        tool_name: str | None,
        start_time: datetime | None,
        end_time: datetime | None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if correlation_id is not None:
            clauses.append("correlation_id = ?")
            params.append(correlation_id)
        normalized_types = tuple(dict.fromkeys(event_types))
        if normalized_types:
            placeholders = ",".join("?" for _ in normalized_types)
            clauses.append(f"event_type IN ({placeholders})")
            params.extend(normalized_types)
        if tool_name is not None:
            clauses.append("tool_name = ?")
            params.append(tool_name)
        if start_time is not None:
            clauses.append("timestamp >= ?")
            params.append(format_timestamp(start_time))
        if end_time is not None:
            clauses.append("timestamp <= ?")
            params.append(format_timestamp(end_time))
        return ("WHERE " + " AND ".join(clauses) if clauses else ""), params

    def query(
        self,
        *,
        correlation_id: str | None = None,
        event_types: Iterable[str] = (),
        tool_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEvent]:
        safe_limit = min(max(int(limit), 1), 500)
        safe_offset = max(int(offset), 0)
        where, params = self._where(
            correlation_id=correlation_id,
            event_types=event_types,
            tool_name=tool_name,
            start_time=start_time,
            end_time=end_time,
        )
        sql = (
            "SELECT "
            + ",".join(_COLUMNS)
            + " FROM audit_events "
            + where
            + " ORDER BY timestamp ASC, id ASC LIMIT ? OFFSET ?"
        )
        conn = connect(self.db_path)
        try:
            rows = conn.execute(sql, [*params, safe_limit, safe_offset]).fetchall()
        except sqlite3.Error as exc:
            raise AuditPersistenceError("audit query failed") from exc
        finally:
            conn.close()
        return [_row_to_event(row) for row in rows]

    def count(
        self,
        *,
        correlation_id: str | None = None,
        event_types: Iterable[str] = (),
        tool_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> int:
        where, params = self._where(
            correlation_id=correlation_id,
            event_types=event_types,
            tool_name=tool_name,
            start_time=start_time,
            end_time=end_time,
        )
        sql = "SELECT COUNT(*) AS total FROM audit_events " + where
        conn = connect(self.db_path)
        try:
            row = conn.execute(sql, params).fetchone()
        except sqlite3.Error as exc:
            raise AuditPersistenceError("audit count failed") from exc
        finally:
            conn.close()
        return int(row["total"]) if row is not None else 0

    def find_by_approval_event(
        self, approval_id: str, event_type: str
    ) -> AuditEvent | None:
        conn = connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT "
                + ",".join(_COLUMNS)
                + " FROM audit_events WHERE approval_id = ? AND event_type = ? "
                "ORDER BY id DESC LIMIT 1",
                (approval_id, event_type),
            ).fetchone()
        except sqlite3.Error as exc:
            raise AuditPersistenceError("audit lookup failed") from exc
        finally:
            conn.close()
        return _row_to_event(row) if row is not None else None