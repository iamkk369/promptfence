from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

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
    return HTTPException(status_code=_status_for(exc), detail="gateway error")


class ApprovalExecuteBody(BaseModel):
    origin: ContentItem


@router.post("/tools/invoke", response_model=GatewayResult)
def submit_tool(req: ToolInvocationRequest):
    try:
        return invoke(req)
    except GatewayError as exc:
        raise _safe_error(exc)


@router.get("/approvals/{approval_id}", response_model=ApprovalRequest)
def get_approval(approval_id: str):
    try:
        return STORE.get(approval_id)
    except GatewayError as exc:
        raise _safe_error(exc)


@router.post("/approvals/{approval_id}/approve", response_model=GatewayResult)
def approve(approval_id: str, body: ApprovalExecuteBody):
    try:
        return approve_and_execute(approval_id, body.origin)
    except GatewayError as exc:
        raise _safe_error(exc)


@router.post("/approvals/{approval_id}/reject", response_model=ApprovalRequest)
def reject_approval(approval_id: str):
    try:
        return reject(approval_id)
    except GatewayError as exc:
        raise _safe_error(exc)