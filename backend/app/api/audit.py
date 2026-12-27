"""Read-only audit API.

All endpoints are GET-only.  There are no endpoints that create, update, or
delete audit records.  Responses use typed models and never expose the SQLite
row id, stack traces, or raw exception text.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.audit.correlation import (
    InvalidCorrelationIdError,
    normalize_correlation_id,
)
from app.audit.errors import AuditPersistenceError
from app.audit.models import AuditEventType
from app.audit.redaction import redact_mapping
from app.audit.service import get_audit_service

router = APIRouter(tags=["audit"])

MAX_LIMIT = 200
DEFAULT_LIMIT = 50


class AuditEventRead(BaseModel):
    event_id: str
    correlation_id: str
    invocation_id: str
    event_type: str
    timestamp: datetime
    source_type: str | None = None
    trust_level: str | None = None
    source_id: str | None = None
    tool_name: str | None = None
    operation: str | None = None
    policy_decision: str | None = None
    policy_reason_code: str | None = None
    policy_id: str | None = None
    approval_id: str | None = None
    approval_state: str | None = None
    execution_outcome: str | None = None
    error_classification: str | None = None
    details: dict[str, Any] = {}

    @classmethod
    def from_event(cls, event) -> "AuditEventRead":
        return cls(
            event_id=event.event_id,
            correlation_id=event.correlation_id,
            invocation_id=event.invocation_id,
            event_type=event.event_type.value,
            timestamp=event.timestamp,
            source_type=event.source_type,
            trust_level=event.trust_level,
            source_id=event.source_id,
            tool_name=event.tool_name,
            operation=event.operation,
            policy_decision=event.policy_decision,
            policy_reason_code=event.policy_reason_code,
            policy_id=event.policy_id,
            approval_id=event.approval_id,
            approval_state=event.approval_state,
            execution_outcome=(
                event.execution_outcome.value
                if event.execution_outcome is not None
                else None
            ),
            error_classification=event.error_classification,
            details=redact_mapping(event.details),
        )


class AuditEventList(BaseModel):
    items: list[AuditEventRead]
    events: list[AuditEventRead]
    total: int
    limit: int
    offset: int


def _first(query, name: str) -> str | None:
    values = query.getlist(name)
    return values[0] if values else None


def _parse_time(value: str | None, label: str) -> datetime | None:
    if value is None:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid {label}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_int(
    value: str | None, label: str, default: int, minimum: int, maximum: int | None = None
) -> int:
    if value is None or value == "":
        return default
    try:
        parsed = int(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid {label}") from exc
    if parsed < minimum:
        raise HTTPException(status_code=422, detail=f"invalid {label}")
    if maximum is not None and parsed > maximum:
        raise HTTPException(status_code=422, detail=f"invalid {label}")
    return parsed


def _parse_filters(query) -> dict[str, Any]:
    correlation_id = _first(query, "correlation_id")
    if correlation_id is not None:
        try:
            correlation_id = normalize_correlation_id(correlation_id)
        except InvalidCorrelationIdError as exc:
            raise HTTPException(status_code=422, detail="invalid correlation_id") from exc

    event_types: list[str] = []
    raw_event_types = _first(query, "event_type")
    if raw_event_types:
        for part in raw_event_types.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                event_types.append(AuditEventType(part).value)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="invalid event_type") from exc

    return {
        "correlation_id": correlation_id,
        "event_types": event_types,
        "tool_name": _first(query, "tool_name"),
        "start_time": _parse_time(_first(query, "start_time") or _first(query, "from") or _first(query, "start"), "start_time"),
        "end_time": _parse_time(_first(query, "end_time") or _first(query, "to") or _first(query, "end"), "end_time"),
        "limit": _parse_int(_first(query, "limit"), "limit", DEFAULT_LIMIT, 1, MAX_LIMIT),
        "offset": _parse_int(_first(query, "offset"), "offset", 0, 0),
    }


def _list_events(filters: dict[str, Any]) -> AuditEventList:
    try:
        service = get_audit_service()
        events = service.query(
            correlation_id=filters["correlation_id"],
            event_types=filters["event_types"],
            tool_name=filters["tool_name"],
            start_time=filters["start_time"],
            end_time=filters["end_time"],
            limit=filters["limit"],
            offset=filters["offset"],
        )
        total = service.count(
            correlation_id=filters["correlation_id"],
            event_types=filters["event_types"],
            tool_name=filters["tool_name"],
            start_time=filters["start_time"],
            end_time=filters["end_time"],
        )
    except AuditPersistenceError:
        raise HTTPException(status_code=503, detail="audit service unavailable") from None
    items = [AuditEventRead.from_event(event) for event in events]
    return AuditEventList(
        items=items,
        events=items,
        total=total,
        limit=filters["limit"],
        offset=filters["offset"],
    )


@router.get("/audit/events", response_model=AuditEventList)
def list_audit_events(request: Request):
    return _list_events(_parse_filters(request.query_params))


@router.get("/audit/events/{event_id}", response_model=AuditEventRead)
def get_audit_event(event_id: str):
    try:
        uuid.UUID(event_id)
    except (ValueError, AttributeError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="invalid event id") from exc
    try:
        event = get_audit_service().get(event_id)
    except AuditPersistenceError:
        raise HTTPException(status_code=503, detail="audit service unavailable") from None
    if event is None:
        raise HTTPException(status_code=404, detail="audit event not found")
    return AuditEventRead.from_event(event)


@router.get("/audit/correlation/{correlation_id}", response_model=AuditEventList)
def list_events_for_correlation(correlation_id: str, request: Request):
    try:
        normalized = normalize_correlation_id(correlation_id)
    except InvalidCorrelationIdError as exc:
        raise HTTPException(status_code=422, detail="invalid correlation_id") from exc
    filters = _parse_filters(request.query_params)
    filters["correlation_id"] = normalized
    return _list_events(filters)