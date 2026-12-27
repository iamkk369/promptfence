from datetime import timedelta
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.audit.correlation import normalize_correlation_id
from app.audit.errors import InvalidCorrelationIdError
from app.policy.models import PolicyDecision
from app.trust.models import ContentItem

APPROVAL_TTL = timedelta(minutes=5)


class ToolInvocationRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str
    operation: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    origin: ContentItem
    correlation_id: str | None = None

    @field_validator("correlation_id", mode="before")
    @classmethod
    def _normalize_correlation(cls, value: object) -> str | None:
        if value is None:
            return None
        try:
            return normalize_correlation_id(value)  # type: ignore[arg-type]
        except InvalidCorrelationIdError as exc:
            raise ValueError(str(exc)) from None


class GatewayStatus(str, Enum):
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"


class GatewayResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: GatewayStatus
    tool_name: str
    operation: str
    decision: PolicyDecision | None = None
    result: Any = None
    approval_id: str | None = None
    reason: str | None = None
    correlation_id: str | None = None
    audit_warning: str | None = None


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str
    tool_name: str
    operation: str
    arguments: dict[str, Any]
    origin_fingerprint: str
    action_fingerprint: str
    policy_reason_code: str
    policy_id: str | None = None
    correlation_id: str | None = None
    # Internal provenance used when recording approval audit events.  Excluded
    # from API serialization so the public approval schema stays stable.
    origin_source_type: str | None = Field(default=None, exclude=True)
    origin_trust_level: str | None = Field(default=None, exclude=True)
    status: ApprovalStatus
    created_at: Any
    expires_at: Any