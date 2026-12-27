"""Audit service facade and process-wide singleton.

The gateway never writes SQLite directly.  It calls this service, which:
applies redaction/size bounds as defence in depth, initializes the schema
lazily, and serializes access within the process.  SQLite itself handles
cross-process locking with WAL/busy-timeout settings.

A failed initialization or write raises :class:`AuditPersistenceError`; the
gateway decides to fail closed.  Audit failures are never swallowed.
"""

from __future__ import annotations

import threading
from typing import Any, Iterable, Sequence

from app.audit.errors import AuditPersistenceError
from app.audit.models import AuditEvent
from app.audit.redaction import redact_mapping, redact_value
from app.audit.repository import AuditRepository
from app.config import settings

MAX_TOOL_NAME = 128
MAX_OPERATION = 64
MAX_REASON_CODE = 128
MAX_POLICY_ID = 128
MAX_APPROVAL_ID = 64
MAX_SOURCE_ID = 256
MAX_CLASSIFICATION = 64


def _cap(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    if len(value) <= limit:
        return value
    return value[:limit] + "...[truncated]"


class AuditService:
    def __init__(self, db_path: str | Any) -> None:
        self.db_path = str(db_path)
        self._repository = AuditRepository(self.db_path)
        self._ready = False
        self._lock = threading.RLock()

    def initialize(self) -> None:
        with self._lock:
            if self._ready:
                return
            self._repository.initialize()
            self._ready = True

    def _ensure(self) -> None:
        if not self._ready:
            self.initialize()

    def _prepare(self, event: AuditEvent) -> AuditEvent:
        # Defence in depth: the event builders already minimize data, but the
        # persistence boundary re-redacts and re-bounds every field.
        return event.model_copy(
            update={
                "source_id": _cap(redact_value(event.source_id), MAX_SOURCE_ID)
                if event.source_id is not None
                else None,
                "tool_name": _cap(event.tool_name, MAX_TOOL_NAME),
                "operation": _cap(event.operation, MAX_OPERATION),
                "policy_reason_code": _cap(event.policy_reason_code, MAX_REASON_CODE),
                "policy_id": _cap(event.policy_id, MAX_POLICY_ID),
                "approval_id": _cap(event.approval_id, MAX_APPROVAL_ID),
                "error_classification": _cap(
                    event.error_classification, MAX_CLASSIFICATION
                ),
                "details": redact_mapping(event.details),
            }
        )

    def record(self, event: AuditEvent) -> AuditEvent:
        with self._lock:
            self._ensure()
            prepared = self._prepare(event)
            try:
                self._repository.insert_many([prepared])
            except AuditPersistenceError:
                raise
            except Exception as exc:  # pragma: no cover - defensive boundary
                raise AuditPersistenceError("audit event write failed") from exc
            return prepared

    def record_many(self, events: Sequence[AuditEvent]) -> list[AuditEvent]:
        if not events:
            return []
        prepared = [self._prepare(event) for event in events]
        with self._lock:
            self._ensure()
            try:
                return self._repository.insert_many(prepared)
            except AuditPersistenceError:
                raise
            except Exception as exc:  # pragma: no cover - defensive boundary
                raise AuditPersistenceError("audit event write failed") from exc

    def record_once(self, event: AuditEvent) -> AuditEvent:
        """Insert an approval-scoped event, tolerating a duplicate insert.

        The schema enforces one approval-scoped event per (approval_id,
        event_type).  If the unique constraint fires, the existing record is
        returned; this keeps repeated expiry/rejection observations from
        duplicating audit entries.
        """
        with self._lock:
            self._ensure()
            prepared = self._prepare(event)
            try:
                self._repository.insert_many([prepared])
                return prepared
            except AuditPersistenceError as exc:
                existing = None
                if prepared.approval_id is not None:
                    try:
                        existing = self._repository.find_by_approval_event(
                            prepared.approval_id, prepared.event_type.value
                        )
                    except AuditPersistenceError:
                        existing = None
                if existing is not None:
                    return existing
                raise exc

    def get(self, event_id: str) -> AuditEvent | None:
        with self._lock:
            self._ensure()
            return self._repository.get(event_id)

    def query(
        self,
        *,
        correlation_id: str | None = None,
        event_types: Iterable[str] = (),
        tool_name: str | None = None,
        start_time=None,
        end_time=None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEvent]:
        with self._lock:
            self._ensure()
            return self._repository.query(
                correlation_id=correlation_id,
                event_types=event_types,
                tool_name=tool_name,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                offset=offset,
            )

    def count(
        self,
        *,
        correlation_id: str | None = None,
        event_types: Iterable[str] = (),
        tool_name: str | None = None,
        start_time=None,
        end_time=None,
    ) -> int:
        with self._lock:
            self._ensure()
            return self._repository.count(
                correlation_id=correlation_id,
                event_types=event_types,
                tool_name=tool_name,
                start_time=start_time,
                end_time=end_time,
            )

    def close(self) -> None:
        self._ready = False


_singleton: AuditService | None = None
_singleton_lock = threading.RLock()


def get_audit_service() -> AuditService:
    """Return the process audit singleton, creating it lazily.

    The configured path is used when the singleton is first created.  Tests
    and embedders use :func:`reset_audit_service` to point the singleton at a
    different database (for example an isolated temporary file).
    """
    global _singleton
    with _singleton_lock:
        if _singleton is None:
            _singleton = AuditService(str(settings.audit_db_path))
        return _singleton


def reset_audit_service(db_path: str | None = None) -> AuditService | None:
    """Replace (or clear) the singleton, optionally initializing a new DB."""
    global _singleton
    with _singleton_lock:
        if _singleton is not None:
            _singleton.close()
        _singleton = None
        if db_path is None:
            return None
        service = AuditService(db_path)
        service.initialize()
        _singleton = service
        return service