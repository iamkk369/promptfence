"""Atomic approval state machine and execution coordination.

Single-process MVP: a ``threading.Lock`` serializes approval lookup,
expiry checks, policy re-evaluation, the execution claim, tool execution,
and the final state transition.  A second concurrent request therefore
observes EXECUTED/FAILED and cannot execute the same approval twice.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from threading import Lock

from app.gateway.exceptions import (
    ApprovalBindingError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalStateError,
    ExecutionFailedError,
)
from app.gateway.models import (
    APPROVAL_TTL,
    ApprovalRequest,
    ApprovalStatus,
    GatewayResult,
    GatewayStatus,
)
from app.policy.immutable import freeze_json
from app.policy.models import PolicyRequest

_TERMINAL_STATES = {
    ApprovalStatus.EXECUTED,
    ApprovalStatus.FAILED,
    ApprovalStatus.REJECTED,
    ApprovalStatus.EXPIRED,
}
_IN_PROGRESS_STATES = {ApprovalStatus.EXECUTING}


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def fingerprint(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _origin_payload(origin) -> dict:
    return {
        "trust_level": origin.trust_level.value,
        "source_type": origin.source_type.value,
        "source_id": origin.source_id,
        "acquired_at": origin.acquired_at.isoformat(),
    }


def origin_fingerprint(origin) -> str:
    return fingerprint(_origin_payload(origin))


def action_fingerprint(tool_name: str, operation: str, arguments: dict) -> str:
    return fingerprint(
        {
            "tool_name": tool_name,
            "operation": operation,
            "arguments": arguments,
        }
    )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ApprovalStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self._items: dict[str, ApprovalRequest] = {}

    def create(
        self,
        tool_name: str,
        operation: str,
        arguments: dict,
        origin,
        policy_reason_code: str = "",
        *,
        correlation_id: str | None = None,
        origin_source_type: str | None = None,
        origin_trust_level: str | None = None,
        policy_id: str | None = None,
    ) -> ApprovalRequest:
        frozen_arguments = freeze_json(arguments)
        approval_id = str(uuid.uuid4())
        if correlation_id is None:
            correlation_id = str(uuid.uuid4())
        now = _utc_now()
        request = ApprovalRequest(
            approval_id=approval_id,
            tool_name=tool_name,
            operation=operation,
            arguments=frozen_arguments,
            origin_fingerprint=origin_fingerprint(origin),
            action_fingerprint=action_fingerprint(
                tool_name, operation, frozen_arguments
            ),
            policy_reason_code=policy_reason_code,
            policy_id=policy_id,
            correlation_id=correlation_id,
            origin_source_type=origin_source_type or origin.source_type.value,
            origin_trust_level=origin_trust_level or origin.trust_level.value,
            status=ApprovalStatus.PENDING,
            created_at=now,
            expires_at=now + APPROVAL_TTL,
        )
        with self._lock:
            self._items[approval_id] = request
        return request

    def discard(self, approval_id: str) -> None:
        """Internal cleanup for an unexposed approval whose audit batch failed.

        The approval is never returned to a client; expiring it prevents a
        late approval from executing after an audit persistence failure.
        """
        with self._lock:
            request = self._items.get(approval_id)
            if request is not None and request.status == ApprovalStatus.PENDING:
                self._items[approval_id] = request.model_copy(
                    update={"status": ApprovalStatus.EXPIRED, "expires_at": _utc_now()}
                )

    def _get_unlocked(self, approval_id: str) -> ApprovalRequest:
        request = self._items.get(approval_id)
        if request is None:
            raise ApprovalNotFoundError("approval not found")
        now = _utc_now()
        if request.status == ApprovalStatus.PENDING and now > request.expires_at:
            self._transition_unlocked(approval_id, ApprovalStatus.EXPIRED)
            request = self._items[approval_id]
        return request

    def _transition_unlocked(
        self, approval_id: str, new_status: ApprovalStatus
    ) -> ApprovalRequest:
        request = self._items[approval_id]
        allowed = {
            ApprovalStatus.PENDING: {
                ApprovalStatus.APPROVED,
                ApprovalStatus.REJECTED,
                ApprovalStatus.EXPIRED,
                ApprovalStatus.EXECUTING,
            },
            ApprovalStatus.APPROVED: {
                ApprovalStatus.EXECUTING,
                ApprovalStatus.REJECTED,
                ApprovalStatus.EXPIRED,
            },
            ApprovalStatus.EXECUTING: {
                ApprovalStatus.EXECUTED,
                ApprovalStatus.FAILED,
            },
        }
        if request.status not in allowed or new_status not in allowed[request.status]:
            raise ApprovalStateError("invalid approval state transition")
        updated = request.model_copy(update={"status": new_status})
        self._items[approval_id] = updated
        return updated

    def get(
        self, approval_id: str, *, audit=None
    ) -> ApprovalRequest:
        with self._lock:
            request = self._get_unlocked(approval_id)
            if request.status == ApprovalStatus.EXPIRED and audit is not None:
                audit(request)
            return request

    def reject(
        self, approval_id: str, *, audit=None
    ) -> ApprovalRequest:
        with self._lock:
            request = self._get_unlocked(approval_id)
            if request.status != ApprovalStatus.PENDING:
                raise ApprovalStateError("only pending approvals can be rejected")
            updated = self._transition_unlocked(approval_id, ApprovalStatus.REJECTED)
            if audit is not None:
                try:
                    audit(updated)
                except Exception:
                    # Roll back the in-memory transition so an unrecorded
                    # rejection is never presented as durable state.
                    self._items[approval_id] = request
                    raise
            return updated

    def execute(
        self,
        approval_id: str,
        origin,
        engine,
        runner,
        *,
        audit=None,
    ) -> GatewayResult:
        """Claim, revalidate, execute, and finalize under a single lock.

        The lock covers policy re-evaluation, the atomic PENDING/APPROVED ->
        EXECUTING claim, tool execution, and the final state transition.  A
        second concurrent caller blocks here and then observes EXECUTED or
        FAILED, so it cannot execute the action again.

        Optional audit hooks are called inside the lock.  The pre-execution
        hook may raise to fail closed before any tool side effect; post-execution
        hooks return an audit warning when the trail could not be completed.
        """
        with self._lock:
            request = self._get_unlocked(approval_id)
            if request.status == ApprovalStatus.EXPIRED:
                raise ApprovalExpiredError("approval expired")

            now = _utc_now()
            if request.status in (
                ApprovalStatus.PENDING,
                ApprovalStatus.APPROVED,
            ) and now > request.expires_at:
                self._transition_unlocked(approval_id, ApprovalStatus.EXPIRED)
                raise ApprovalExpiredError("approval expired")

            if request.status in _TERMINAL_STATES:
                raise ApprovalStateError("approval is not executable")
            if request.status in _IN_PROGRESS_STATES:
                raise ApprovalStateError("approval is already in progress")

            expected_action = action_fingerprint(
                request.tool_name, request.operation, request.arguments
            )
            if request.action_fingerprint != expected_action:
                raise ApprovalBindingError("approval action binding mismatch")
            if request.origin_fingerprint != origin_fingerprint(origin):
                raise ApprovalBindingError("approval origin binding mismatch")

            policy_request = PolicyRequest(
                tool_name=request.tool_name,
                operation=request.operation,
                arguments=request.arguments,
                origin=origin,
            )
            decision = engine.evaluate(policy_request)
            if decision.decision.value not in ("ALLOW", "REQUIRE_APPROVAL"):
                return GatewayResult(
                    status=GatewayStatus.BLOCKED,
                    tool_name=request.tool_name,
                    operation=request.operation,
                    decision=decision,
                    approval_id=request.approval_id,
                    reason=decision.reason_code,
                    correlation_id=request.correlation_id,
                )
            if decision.decision.value == "REQUIRE_APPROVAL":
                # M4 returns REQUIRE_APPROVAL for sensitive exports.  This
                # approval is valid only if the fresh decision is exactly the
                # same approval-backed policy requirement; any BLOCK or a
                # different requirement fails closed.
                if request.policy_reason_code != decision.reason_code:
                    return GatewayResult(
                        status=GatewayStatus.BLOCKED,
                        tool_name=request.tool_name,
                        operation=request.operation,
                        decision=decision,
                        approval_id=request.approval_id,
                        reason=decision.reason_code,
                        correlation_id=request.correlation_id,
                    )

            if audit is not None:
                # Fail closed: if this batch cannot be persisted, the
                # exception propagates before the approval is claimed or the
                # tool is invoked.
                audit.pre_execution(request, decision)

            if request.status == ApprovalStatus.PENDING:
                self._transition_unlocked(
                    request.approval_id, ApprovalStatus.APPROVED
                )
            self._transition_unlocked(
                request.approval_id, ApprovalStatus.EXECUTING
            )

            try:
                result = runner(request.tool_name, request.arguments)
            except Exception as exc:
                self._transition_unlocked(request.approval_id, ApprovalStatus.FAILED)
                warning = None
                if audit is not None:
                    warning = audit.execution_failed(
                        request, decision, exc, ApprovalStatus.FAILED
                    )
                raise ExecutionFailedError(
                    "tool execution failed", audit_warning=warning
                ) from None

            self._transition_unlocked(request.approval_id, ApprovalStatus.EXECUTED)
            warning = None
            if audit is not None:
                warning = audit.execution_succeeded(
                    request, decision, result, ApprovalStatus.EXECUTED
                )
            return GatewayResult(
                status=GatewayStatus.EXECUTED,
                tool_name=request.tool_name,
                operation=request.operation,
                decision=decision,
                result=result,
                approval_id=request.approval_id,
                correlation_id=request.correlation_id,
                audit_warning=warning,
            )