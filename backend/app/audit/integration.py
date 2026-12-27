"""Audit event builders and approval-state integration hooks.

Event construction is separated from the state machine so the approval store
keeps its locking and transition semantics intact.  The gateway passes hooks
into ``ApprovalStore.execute``/``reject``/``get``; hooks record structured
events and can fail closed before execution.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any
from uuid import uuid4

from app.audit.errors import AuditPersistenceError
from app.audit.models import (
    AuditEvent,
    AuditEventType,
    ExecutionOutcome,
    utc_now,
)
from app.audit.redaction import (
    build_safe_arguments,
    build_safe_result,
    build_policy_details,
    safe_error_details,
)
from app.gateway.approvals import ApprovalRequest
from app.gateway.models import ApprovalStatus
from app.policy.models import PolicyDecision
from app.trust.models import ContentItem

logger = logging.getLogger("app.audit.integration")


def _origin_parts(
    origin: ContentItem,
) -> tuple[str | None, str | None, str | None]:
    return origin.source_type.value, origin.trust_level.value, origin.source_id


def _resolve_tool_args(
    approval: ApprovalRequest | None,
    tool_name: str | None,
    operation: str | None,
    arguments: dict[str, Any] | None,
) -> tuple[str | None, str | None, dict[str, Any]]:
    if approval is not None:
        return approval.tool_name, approval.operation, approval.arguments
    return tool_name, operation, arguments or {}


def _args_details(
    approval: ApprovalRequest | None,
    tool_name: str | None,
    operation: str | None,
    arguments: dict[str, Any] | None,
) -> dict[str, Any]:
    resolved_tool, resolved_operation, resolved_arguments = _resolve_tool_args(
        approval, tool_name, operation, arguments
    )
    details = build_safe_arguments(resolved_tool, resolved_arguments)
    if approval is not None:
        details["action_fingerprint"] = approval.action_fingerprint
    return details


def _merge(*parts: dict[str, Any] | None) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for part in parts:
        if part:
            result.update(part)
    return result


def build_received_event(
    *,
    correlation_id: str,
    invocation_id: str,
    tool_name: str,
    operation: str,
    origin: ContentItem,
    arguments: dict[str, Any],
    timestamp: datetime,
) -> AuditEvent:
    source_type, trust_level, source_id = _origin_parts(origin)
    details = build_safe_arguments(tool_name, arguments)
    if source_id:
        details["source_id"] = source_id[:256]
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.TOOL_INVOCATION_RECEIVED,
        timestamp=timestamp,
        source_type=source_type,
        trust_level=trust_level,
        source_id=source_id,
        tool_name=tool_name,
        operation=operation,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_policy_allowed_event(
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    approval: ApprovalRequest | None = None,
    tool_name: str | None = None,
    operation: str | None = None,
    arguments: dict[str, Any] | None = None,
    details_extra: dict[str, Any] | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    resolved_tool, resolved_operation, resolved_arguments = _resolve_tool_args(
        approval, tool_name, operation, arguments
    )
    details = _merge(
        build_policy_details(decision),
        build_safe_arguments(resolved_tool, resolved_arguments),
        details_extra,
    )
    if approval is not None:
        details["action_fingerprint"] = approval.action_fingerprint
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.POLICY_ALLOWED,
        timestamp=timestamp or utc_now(),
        tool_name=resolved_tool,
        operation=resolved_operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id if approval else None,
        approval_state="APPROVED" if approval else None,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_policy_blocked_event(
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    approval: ApprovalRequest | None = None,
    tool_name: str | None = None,
    operation: str | None = None,
    arguments: dict[str, Any] | None = None,
    details_extra: dict[str, Any] | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    resolved_tool, resolved_operation, resolved_arguments = _resolve_tool_args(
        approval, tool_name, operation, arguments
    )
    details = _merge(
        build_policy_details(decision),
        build_safe_arguments(resolved_tool, resolved_arguments),
        details_extra,
    )
    if approval is not None:
        details["action_fingerprint"] = approval.action_fingerprint
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.POLICY_BLOCKED,
        timestamp=timestamp or utc_now(),
        tool_name=resolved_tool,
        operation=resolved_operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id if approval else None,
        approval_state=approval.status.value if approval else None,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_approval_required_event(
    approval: ApprovalRequest,
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    timestamp: datetime | None = None,
) -> AuditEvent:
    details = _args_details(approval, None, None, None)
    details["expires_at"] = approval.expires_at.isoformat()
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.APPROVAL_REQUIRED,
        timestamp=timestamp or utc_now(),
        tool_name=approval.tool_name,
        operation=approval.operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id,
        approval_state=approval.status.value,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_execution_started_event(
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    approval: ApprovalRequest | None = None,
    tool_name: str | None = None,
    operation: str | None = None,
    arguments: dict[str, Any] | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    resolved_tool, resolved_operation, resolved_arguments = _resolve_tool_args(
        approval, tool_name, operation, arguments
    )
    details = build_safe_arguments(resolved_tool, resolved_arguments)
    if approval is not None:
        details["action_fingerprint"] = approval.action_fingerprint
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.TOOL_EXECUTION_STARTED,
        timestamp=timestamp or utc_now(),
        tool_name=resolved_tool,
        operation=resolved_operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id if approval else None,
        approval_state="EXECUTING" if approval else None,
        execution_outcome=ExecutionOutcome.STARTED,
        details=details,
    )


def build_execution_succeeded_event(
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    approval: ApprovalRequest | None = None,
    tool_name: str | None = None,
    operation: str | None = None,
    arguments: dict[str, Any] | None = None,
    result: Any = None,
    final_status: ApprovalStatus | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    resolved_tool, resolved_operation, resolved_arguments = _resolve_tool_args(
        approval, tool_name, operation, arguments
    )
    details = _merge(
        build_safe_arguments(resolved_tool, resolved_arguments),
        {"safe_result": build_safe_result(resolved_tool, result)},
    )
    if approval is not None:
        details["action_fingerprint"] = approval.action_fingerprint
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.TOOL_EXECUTION_SUCCEEDED,
        timestamp=timestamp or utc_now(),
        tool_name=resolved_tool,
        operation=resolved_operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id if approval else None,
        approval_state=(
            final_status.value
            if final_status is not None
            else ("EXECUTED" if approval is not None else None)
        ),
        execution_outcome=ExecutionOutcome.SUCCEEDED,
        details=details,
    )


def build_execution_failed_event(
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    approval: ApprovalRequest | None = None,
    tool_name: str | None = None,
    operation: str | None = None,
    arguments: dict[str, Any] | None = None,
    error: BaseException,
    final_status: ApprovalStatus | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    resolved_tool, resolved_operation, resolved_arguments = _resolve_tool_args(
        approval, tool_name, operation, arguments
    )
    error_summary = safe_error_details(error)
    details = _merge(
        build_safe_arguments(resolved_tool, resolved_arguments),
        error_summary,
        {"safe_error": error_summary},
    )
    if approval is not None:
        details["action_fingerprint"] = approval.action_fingerprint
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.TOOL_EXECUTION_FAILED,
        timestamp=timestamp or utc_now(),
        tool_name=resolved_tool,
        operation=resolved_operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id if approval else None,
        approval_state=(
            final_status.value
            if final_status is not None
            else ("FAILED" if approval is not None else None)
        ),
        execution_outcome=ExecutionOutcome.FAILED,
        error_classification=error_summary["error_classification"],
        details=details,
    )


def build_approval_approved_event(
    approval: ApprovalRequest,
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
    timestamp: datetime | None = None,
) -> AuditEvent:
    details = _args_details(approval, None, None, None)
    details["fresh_policy_decision"] = decision.decision.value
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.APPROVAL_APPROVED,
        timestamp=timestamp or utc_now(),
        tool_name=approval.tool_name,
        operation=approval.operation,
        policy_decision=decision.decision.value,
        policy_reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        approval_id=approval.approval_id,
        approval_state="APPROVED",
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_approval_rejected_event(
    approval: ApprovalRequest,
    *,
    correlation_id: str,
    invocation_id: str,
    timestamp: datetime | None = None,
) -> AuditEvent:
    details = _args_details(approval, None, None, None)
    details["reason"] = "rejected_by_operator"
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.APPROVAL_REJECTED,
        timestamp=timestamp or utc_now(),
        tool_name=approval.tool_name,
        operation=approval.operation,
        approval_id=approval.approval_id,
        approval_state=approval.status.value,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_approval_expired_event(
    approval: ApprovalRequest,
    *,
    correlation_id: str,
    invocation_id: str,
    timestamp: datetime | None = None,
) -> AuditEvent:
    details = _args_details(approval, None, None, None)
    details["expires_at"] = approval.expires_at.isoformat()
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.APPROVAL_EXPIRED,
        timestamp=timestamp or utc_now(),
        tool_name=approval.tool_name,
        operation=approval.operation,
        approval_id=approval.approval_id,
        approval_state=approval.status.value,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_gateway_validation_blocked_event(
    *,
    correlation_id: str,
    invocation_id: str,
    tool_name: str,
    operation: str,
    origin: ContentItem,
    arguments: dict[str, Any],
    reason: str,
    policy_id: str,
    error: BaseException | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    source_type, trust_level, source_id = _origin_parts(origin)
    details = build_safe_arguments(tool_name, arguments)
    if source_id:
        details["source_id"] = source_id[:256]
    if error is not None:
        details.update(safe_error_details(error))
    return AuditEvent(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        event_type=AuditEventType.POLICY_BLOCKED,
        timestamp=timestamp or utc_now(),
        source_type=source_type,
        trust_level=trust_level,
        source_id=source_id,
        tool_name=tool_name,
        operation=operation,
        policy_decision="BLOCK",
        policy_reason_code=reason,
        policy_id=policy_id,
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details=details,
    )


def build_pre_execution_events(
    approval: ApprovalRequest,
    decision: PolicyDecision,
    *,
    correlation_id: str,
    invocation_id: str,
) -> list[AuditEvent]:
    events: list[AuditEvent] = []
    if decision.decision.value == "ALLOW":
        events.append(
            build_policy_allowed_event(
                decision,
                correlation_id=correlation_id,
                invocation_id=invocation_id,
                approval=approval,
            )
        )
    events.append(
        build_approval_approved_event(
            approval,
            decision,
            correlation_id=correlation_id,
            invocation_id=invocation_id,
        )
    )
    events.append(
        build_execution_started_event(
            decision,
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            approval=approval,
        )
    )
    return events


class ApprovalAuditHooks:
    """Hooks passed into the approval state machine.

    Pre-execution hooks fail closed (exceptions propagate).  Post-execution
    hooks return an explicit audit warning on persistence failure so the
    gateway can report an incomplete trail without hiding the execution.
    """

    def __init__(self, service: Any, invocation_id: str) -> None:
        self._service = service
        self._invocation_id = invocation_id
        self._resolved_correlations: dict[str, str] = {}

    def _correlation(self, approval: ApprovalRequest) -> str:
        if approval.correlation_id:
            return approval.correlation_id
        return self._resolved_correlations.setdefault(
            approval.approval_id, str(uuid4())
        )

    def correlation_for(self, approval: ApprovalRequest) -> str:
        return self._correlation(approval)

    def pre_execution(
        self, approval: ApprovalRequest, decision: PolicyDecision
    ) -> None:
        correlation_id = self._correlation(approval)
        events = build_pre_execution_events(
            approval,
            decision,
            correlation_id=correlation_id,
            invocation_id=self._invocation_id,
        )
        self._service.record_many(events)

    def execution_succeeded(
        self,
        approval: ApprovalRequest,
        decision: PolicyDecision,
        result: Any,
        final_status: ApprovalStatus,
    ) -> str | None:
        event = build_execution_succeeded_event(
            decision,
            correlation_id=self._correlation(approval),
            invocation_id=self._invocation_id,
            approval=approval,
            result=result,
            final_status=final_status,
        )
        try:
            self._service.record_once(event)
        except AuditPersistenceError:
            logger.error(
                "audit post-execution write failed event_type=%s approval_id=%s",
                event.event_type.value,
                approval.approval_id,
            )
            return "audit incomplete"
        return None

    def execution_failed(
        self,
        approval: ApprovalRequest,
        decision: PolicyDecision,
        error: BaseException,
        final_status: ApprovalStatus,
    ) -> str | None:
        event = build_execution_failed_event(
            decision,
            correlation_id=self._correlation(approval),
            invocation_id=self._invocation_id,
            approval=approval,
            error=error,
            final_status=final_status,
        )
        try:
            self._service.record_once(event)
        except AuditPersistenceError:
            logger.error(
                "audit post-execution write failed event_type=%s approval_id=%s",
                event.event_type.value,
                approval.approval_id,
            )
            return "audit incomplete"
        return None

    def approval_rejected(self, approval: ApprovalRequest) -> None:
        event = build_approval_rejected_event(
            approval,
            correlation_id=self._correlation(approval),
            invocation_id=self._invocation_id,
        )
        self._service.record_once(event)

    def approval_expired(self, approval: ApprovalRequest) -> None:
        event = build_approval_expired_event(
            approval,
            correlation_id=self._correlation(approval),
            invocation_id=self._invocation_id,
        )
        try:
            self._service.record_once(event)
        except AuditPersistenceError:
            logger.error(
                "audit expiry write failed approval_id=%s", approval.approval_id
            )


def build_approval_hooks(service: Any, invocation_id: str) -> ApprovalAuditHooks:
    return ApprovalAuditHooks(service, invocation_id)