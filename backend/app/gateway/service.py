from app.gateway.approvals import ApprovalStore
from app.gateway.exceptions import (
    InvalidToolRequestError,
    UnknownToolError,
)
from app.gateway.models import (
    ApprovalRequest,
    GatewayResult,
    GatewayStatus,
    ToolInvocationRequest,
)
from app.gateway.tools import document_reader, email_sender, file_exporter
from app.policy.engine import PolicyEngine
from app.policy.exceptions import InvalidOriginError, InvalidPolicyRequestError
from app.policy.models import PolicyRequest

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


def invoke(req: ToolInvocationRequest) -> GatewayResult:
    if req.tool_name not in TOOLS:
        raise UnknownToolError("unknown tool")
    _tool_fn, expected_operation = TOOLS[req.tool_name]
    if req.operation != expected_operation:
        raise InvalidToolRequestError("invalid operation")

    try:
        policy_request = PolicyRequest(
            tool_name=req.tool_name,
            operation=req.operation,
            arguments=req.arguments,
            origin=req.origin,
        )
        decision = ENGINE.evaluate(policy_request)
    except (InvalidOriginError, InvalidPolicyRequestError):
        # Fail closed on missing, invalid, or incomplete security context.
        return GatewayResult(
            status=GatewayStatus.BLOCKED,
            tool_name=req.tool_name,
            operation=req.operation,
            reason="invalid_security_context",
        )

    if decision.decision.value == "BLOCK":
        return GatewayResult(
            status=GatewayStatus.BLOCKED,
            tool_name=req.tool_name,
            operation=req.operation,
            decision=decision,
            reason=decision.reason_code,
        )

    if decision.decision.value == "REQUIRE_APPROVAL":
        approval = STORE.create(
            req.tool_name,
            req.operation,
            req.arguments,
            req.origin,
            policy_reason_code=decision.reason_code,
        )
        return GatewayResult(
            status=GatewayStatus.PENDING_APPROVAL,
            tool_name=req.tool_name,
            operation=req.operation,
            decision=decision,
            approval_id=approval.approval_id,
        )

    # ALLOW: the gateway is the only execution path.
    try:
        result = _run_tool(req.tool_name, req.arguments)
    except Exception:
        return GatewayResult(
            status=GatewayStatus.FAILED,
            tool_name=req.tool_name,
            operation=req.operation,
            decision=decision,
            reason="execution_failed",
        )
    return GatewayResult(
        status=GatewayStatus.EXECUTED,
        tool_name=req.tool_name,
        operation=req.operation,
        decision=decision,
        result=result,
    )


def approve_and_execute(
    approval_id: str,
    origin,
) -> GatewayResult:
    """Approve and execute atomically after a fresh policy evaluation.

    The entire claim/re-evaluation/execution/finalization sequence is
    serialized by ApprovalStore._lock.  Pending approvals are approved as
    part of the atomic claim; already-approved approvals can be executed only
    once.
    """
    return STORE.execute(
        approval_id,
        origin,
        ENGINE,
        _run_tool,
    )


def reject(approval_id: str) -> ApprovalRequest:
    return STORE.reject(approval_id)