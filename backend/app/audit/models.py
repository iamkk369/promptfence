"""Audit event models.

Events are structured records.  Free-form text is limited to safe, bounded
metadata; raw document bodies and email message bodies are never part of the
event model.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AuditEventType(str, Enum):
    TOOL_INVOCATION_RECEIVED = "TOOL_INVOCATION_RECEIVED"
    POLICY_ALLOWED = "POLICY_ALLOWED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_APPROVED = "APPROVAL_APPROVED"
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    TOOL_EXECUTION_STARTED = "TOOL_EXECUTION_STARTED"
    TOOL_EXECUTION_SUCCEEDED = "TOOL_EXECUTION_SUCCEEDED"
    TOOL_EXECUTION_FAILED = "TOOL_EXECUTION_FAILED"


class ExecutionOutcome(str, Enum):
    NOT_EXECUTED = "NOT_EXECUTED"
    STARTED = "STARTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


# Event types that belong to one approval/execution attempt and therefore use
# the (approval_id, event_type) uniqueness constraint.
_APPROVAL_SCOPED_EVENT_TYPES = frozenset(
    {
        AuditEventType.APPROVAL_REQUIRED.value,
        AuditEventType.APPROVAL_APPROVED.value,
        AuditEventType.APPROVAL_REJECTED.value,
        AuditEventType.APPROVAL_EXPIRED.value,
        AuditEventType.TOOL_EXECUTION_STARTED.value,
        AuditEventType.TOOL_EXECUTION_SUCCEEDED.value,
        AuditEventType.TOOL_EXECUTION_FAILED.value,
    }
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_timestamp(value: datetime) -> str:
    """Format an aware datetime as fixed-width UTC ISO-8601 (microseconds, Z)."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_timestamp(value: str) -> datetime:
    """Parse a stored timestamp, accepting the canonical format and ISO-8601."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("audit timestamp must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def _json_safe_details(value: Mapping[str, Any]) -> dict[str, Any]:
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("audit details must be JSON-compatible") from exc
    return dict(value)


class AuditEvent(BaseModel):
    """A single structured audit record.

    ``details`` intentionally contains safe summaries and identifiers only.
    The persistence layer redacts secret-like fields again as defence in
    depth and enforces size bounds before writing.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    correlation_id: str
    invocation_id: str
    event_type: AuditEventType
    timestamp: datetime = Field(default_factory=utc_now)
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
    execution_outcome: ExecutionOutcome | None = None
    error_classification: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _timestamp_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("audit timestamp must be timezone-aware")
        return value.astimezone(timezone.utc)

    @field_validator("details", mode="before")
    @classmethod
    def _details_must_be_mapping(cls, value: object) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise ValueError("audit details must be a mapping")
        return _json_safe_details(value)

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:
        data = super().model_dump(**kwargs)
        # Keep enum values as plain strings for stable storage/API output.
        for key in ("event_type", "execution_outcome"):
            if key in data and hasattr(data[key], "value"):
                data[key] = data[key].value
        return data