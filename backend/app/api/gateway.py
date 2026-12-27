from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ValidationError

from app.audit.errors import AuditUnavailableError
from app.audit.integration import build_approval_hooks
from app.audit.service import get_audit_service
from app.gateway.exceptions import (
    ApprovalBindingError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalStateError,
    ExecutionFailedError,
    GatewayError,
    InvalidToolRequestError,
    UnknownToolError,
)
from app.gateway.models import (
    ApprovalRequest,
    GatewayResult,
    ToolInvocationRequest,
)
from app.gateway.service import approve_and_execute, reject, STORE, invoke
from app.trust.models import ContentItem
from uuid import uuid4

router = APIRouter(tags=["gateway"])


def _status_for(exc: GatewayError) -> int:
    if isinstance(exc, ApprovalNotFoundError):
        return 404
    if isinstance(exc, ApprovalExpiredError):
        return 410
    if isinstance(exc, (ApprovalBindingError, ApprovalStateError)):
        return 409
    if isinstance(exc, ExecutionFailedError):
        return 500
    if isinstance(exc, (UnknownToolError, InvalidToolRequestError)):
        return 400
    return 400


def _safe_error(exc: GatewayError) -> HTTPException:
    detail = "gateway error"
    if isinstance(exc, ExecutionFailedError) and exc.audit_warning:
        detail = f"gateway error: {exc.audit_warning}"
    return HTTPException(status_code=_status_for(exc), detail=detail)


class ApprovalExecuteBody(BaseModel):
    origin: ContentItem


def _with_header_correlation(
    req: ToolInvocationRequest, request: Request
) -> ToolInvocationRequest:
    if req.correlation_id is not None:
        return req
    header = request.headers.get("x-correlation-id")
    if header is None:
        return req
    try:
        return ToolInvocationRequest(
            tool_name=req.tool_name,
            operation=req.operation,
            arguments=req.arguments,
            origin=req.origin,
            correlation_id=header,
        )
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail="invalid correlation id") from exc


@router.post("/tools/invoke", response_model=GatewayResult)
def submit_tool(req: ToolInvocationRequest, request: Request):
    req = _with_header_correlation(req, request)
    try:
        return invoke(req)
    except GatewayError as exc:
        raise _safe_error(exc)
    except AuditUnavailableError:
        raise HTTPException(status_code=503, detail="audit unavailable")


@router.get("/approvals/{approval_id}", response_model=ApprovalRequest)
def get_approval(approval_id: str):
    hooks = build_approval_hooks(get_audit_service(), str(uuid4()))
    try:
        return STORE.get(approval_id, audit=hooks.approval_expired)
    except GatewayError as exc:
        raise _safe_error(exc)


@router.post("/approvals/{approval_id}/approve", response_model=GatewayResult)
def approve(approval_id: str, body: ApprovalExecuteBody):
    try:
        return approve_and_execute(approval_id, body.origin)
    except GatewayError as exc:
        raise _safe_error(exc)
    except AuditUnavailableError:
        raise HTTPException(status_code=503, detail="audit unavailable")


@router.post("/approvals/{approval_id}/reject", response_model=ApprovalRequest)
def reject_approval(approval_id: str):
    try:
        return reject(approval_id)
    except GatewayError as exc:
        raise _safe_error(exc)
    except AuditUnavailableError:
        raise HTTPException(status_code=503, detail="audit unavailable")