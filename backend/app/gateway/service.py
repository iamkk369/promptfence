"""Secure tool gateway with M6 audit integration.

The gateway remains the single execution path and the PolicyEngine remains
the only authorization decision point.  Audit integration is additive:

* a required pre-execution audit batch is committed before any tool runs;
* if that batch cannot be persisted, the gateway fails closed without
  executing and raises ``AuditUnavailableError`` (HTTP 503);
* post-execution audit failures set an explicit ``audit_warning`` and are
  logged, because the execution already occurred and must not be hidden.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import uuid4

from app.audit.correlation import generate_correlation_id
from app.audit.errors import AuditPersistenceError, AuditUnavailableError
from app.audit.integration import (
    build_approval_required_event,
    build_approval_hooks,
    build_execution_failed_event,
    build_execution_succeeded_event,
    build_execution_started_event,
    build_gateway_validation_blocked_event,
    build_policy_allowed_event,
    build_policy_blocked_event,
    build_received_event,
)
from app.audit.service import get_audit_service
from app.gateway.approvals import ApprovalStore
from app.gateway.exceptions import (
    ApprovalExpiredError,
    InvalidToolRequestError,
    UnknownToolError,
)
from app.gateway.models import (
    ApprovalRequest,
    ApprovalStatus,
    GatewayResult,
    GatewayStatus,
    ToolInvocationRequest,
)
from app.gateway.tools import document_reader, email_sender, file_exporter
from app.policy.engine import PolicyEngine
from app.policy.exceptions import InvalidOriginError, InvalidPolicyRequestError
from app.policy.models import PolicyDecision, PolicyRequest

logger = logging.getLogger("app.gateway.audit")

AUDIT_WARNING = "audit incomplete"

TOOLS = {
    "document_reader": (document_reader, "read"),
    "email_sender": (email_sender, "send"),
    "file_exporter": (file_exporter, "export"),
}

STORE = ApprovalStore()
ENGINE = PolicyEngine()


def _run_tool(tool_name: str, arguments: dict):
    tool_fn, _ = TOOLS[tool_name]
    return tool_fn(arguments)


def _service():
    return get_audit_service()


def _record_best_effort(events: list) -> str | None:
    try:
        _service().record_many(events)
        return None
    except AuditPersistenceError:
        logger.error("audit persistence failed for %d event(s)", len(events))
        return AUDIT_WARNING


def _record_once_best_effort(event) -> str | None:
    try:
        _service().record_once(event)
        return None
    except AuditPersistenceError:
        logger.error(
            "audit persistence failed event_type=%s", event.event_type.value
        )
        return AUDIT_WARNING


def _received_event(
    req: ToolInvocationRequest, correlation_id: str, invocation_id: str, timestamp: datetime
):
    return build_received_event(
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        tool_name=req.tool_name,
        operation=req.operation,
        origin=req.origin,
        arguments=req.arguments,
        timestamp=timestamp,
    )


def invoke(req: ToolInvocationRequest) -> GatewayResult:
    correlation_id = req.correlation_id or generate_correlation_id()
    invocation_id = str(uuid4())
    received_at = datetime.now(timezone.utc)

    if req.tool_name not in TOOLS:
        event = build_gateway_validation_blocked_event(
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            tool_name=req.tool_name,
            operation=req.operation,
            origin=req.origin,
            arguments=req.arguments,
            reason="unknown_tool",
            policy_id="gateway_validation",
        )
        _record_best_effort([_received_event(req, correlation_id, invocation_id, received_at), event])
        raise UnknownToolError("unknown tool")

    _tool_fn, expected_operation = TOOLS[req.tool_name]
    if req.operation != expected_operation:
        event = build_gateway_validation_blocked_event(
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            tool_name=req.tool_name,
            operation=req.operation,
            origin=req.origin,
            arguments=req.arguments,
            reason="invalid_operation",
            policy_id="gateway_validation",
        )
        _record_best_effort([_received_event(req, correlation_id, invocation_id, received_at), event])
        raise InvalidToolRequestError("invalid operation")

    try:
        policy_request = PolicyRequest(
            tool_name=req.tool_name,
            operation=req.operation,
            arguments=req.arguments,
            origin=req.origin,
        )
        decision = ENGINE.evaluate(policy_request)
    except (InvalidOriginError, InvalidPolicyRequestError) as exc:
        # Fail closed on missing, invalid, or incomplete security context.
        received = _received_event(req, correlation_id, invocation_id, received_at)
        blocked = build_gateway_validation_blocked_event(
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            tool_name=req.tool_name,
            operation=req.operation,
            origin=req.origin,
            arguments=req.arguments,
            reason="invalid_security_context",
            policy_id="gateway_fail_closed",
            error=exc,
            timestamp=received_at,
        )
        warning = _record_best_effort([received, blocked])
        return GatewayResult(
            status=GatewayStatus.BLOCKED,
            tool_name=req.tool_name,
            operation=req.operation,
            reason="invalid_security_context",
            correlation_id=correlation_id,
            audit_warning=warning,
        )

    received = _received_event(req, correlation_id, invocation_id, received_at)

    if decision.decision.value == "BLOCK":
        blocked = build_policy_blocked_event(
            decision,
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            tool_name=req.tool_name,
            operation=req.operation,
            arguments=req.arguments,
        )
        warning = _record_best_effort([received, blocked])
        return GatewayResult(
            status=GatewayStatus.BLOCKED,
            tool_name=req.tool_name,
            operation=req.operation,
            decision=decision,
            reason=decision.reason_code,
            correlation_id=correlation_id,
            audit_warning=warning,
        )

    if decision.decision.value == "REQUIRE_APPROVAL":
        approval = STORE.create(
            req.tool_name,
            req.operation,
            req.arguments,
            req.origin,
            policy_reason_code=decision.reason_code,
            correlation_id=correlation_id,
            policy_id=decision.policy_id,
        )
        required = build_approval_required_event(
            approval,
            decision,
            correlation_id=correlation_id,
            invocation_id=invocation_id,
        )
        try:
            _service().record_many([received, required])
        except AuditPersistenceError:
            # The approval was never exposed; expire it so it cannot be
            # approved later if this process retains state.
            STORE.discard(approval.approval_id)
            logger.error("audit persistence failed while creating approval request")
            raise AuditUnavailableError("audit unavailable") from None
        return GatewayResult(
            status=GatewayStatus.PENDING_APPROVAL,
            tool_name=req.tool_name,
            operation=req.operation,
            decision=decision,
            approval_id=approval.approval_id,
            correlation_id=correlation_id,
        )

    # ALLOW: commit the invocation, policy, and execution-start records as one
    # batch before any tool side effect occurs.
    allowed = build_policy_allowed_event(
        decision,
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        tool_name=req.tool_name,
        operation=req.operation,
        arguments=req.arguments,
    )
    started = build_execution_started_event(
        decision,
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        tool_name=req.tool_name,
        operation=req.operation,
        arguments=req.arguments,
    )
    try:
        _service().record_many([received, allowed, started])
    except AuditPersistenceError:
        logger.error("audit persistence failed before execution")
        raise AuditUnavailableError("audit unavailable") from None

    try:
        result = _run_tool(req.tool_name, req.arguments)
    except Exception as exc:
        failed = build_execution_failed_event(
            decision,
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            tool_name=req.tool_name,
            operation=req.operation,
            arguments=req.arguments,
            error=exc,
        )
        warning = _record_once_best_effort(failed)
        return GatewayResult(
            status=GatewayStatus.FAILED,
            tool_name=req.tool_name,
            operation=req.operation,
            decision=decision,
            reason="execution_failed",
            correlation_id=correlation_id,
            audit_warning=warning,
        )

    succeeded = build_execution_succeeded_event(
        decision,
        correlation_id=correlation_id,
        invocation_id=invocation_id,
        tool_name=req.tool_name,
        operation=req.operation,
        arguments=req.arguments,
        result=result,
    )
    warning = _record_once_best_effort(succeeded)
    return GatewayResult(
        status=GatewayStatus.EXECUTED,
        tool_name=req.tool_name,
        operation=req.operation,
        decision=decision,
        result=result,
        correlation_id=correlation_id,
        audit_warning=warning,
    )


def approve_and_execute(
    approval_id: str,
    origin,
) -> GatewayResult:
    """Approve and execute atomically after a fresh policy evaluation.

    The approval store owns state transitions and locking.  Audit hooks run
    inside that lock: the pre-execution batch must persist before the claim,
    and post-execution outcomes are recorded immediately afterward.
    """
    invocation_id = str(uuid4())
    service = _service()
    hooks = build_approval_hooks(service, invocation_id)

    approval = STORE.get(approval_id, audit=hooks.approval_expired)
    if approval.status == ApprovalStatus.EXPIRED:
        raise ApprovalExpiredError("approval expired")
    correlation_id = hooks.correlation_for(approval)

    try:
        result = STORE.execute(
            approval_id,
            origin,
            ENGINE,
            _run_tool,
            audit=hooks,
        )
    except ApprovalExpiredError:
        # The store may have observed expiry between the initial get and the
        # claim; record it once and preserve the existing 410 behavior.
        STORE.get(approval_id, audit=hooks.approval_expired)
        raise ApprovalExpiredError("approval expired") from None
    except AuditPersistenceError:
        raise AuditUnavailableError("audit unavailable") from None

    if result.status == GatewayStatus.BLOCKED:
        # Fresh policy re-evaluation blocked the stale approval.  The state
        # machine leaves it PENDING; record that policy decision.
        blocked = build_policy_blocked_event(
            result.decision,
            correlation_id=correlation_id,
            invocation_id=invocation_id,
            approval=approval,
            details_extra={"gateway_outcome": "BLOCKED"},
        )
        warning = _record_once_best_effort(blocked)
        if warning:
            result = result.model_copy(update={"audit_warning": warning})

    if result.correlation_id is None:
        result = result.model_copy(update={"correlation_id": correlation_id})
    return result


def reject(approval_id: str) -> ApprovalRequest:
    invocation_id = str(uuid4())
    service = _service()
    hooks = build_approval_hooks(service, invocation_id)

    approval = STORE.get(approval_id, audit=hooks.approval_expired)
    if approval.status == ApprovalStatus.EXPIRED:
        raise ApprovalExpiredError("approval expired")

    try:
        return STORE.reject(approval_id, audit=hooks.approval_rejected)
    except AuditPersistenceError:
        raise AuditUnavailableError("audit unavailable") from None