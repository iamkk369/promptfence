class GatewayError(Exception):
    """Base class for gateway errors exposed as safe API errors."""


class InvalidToolRequestError(GatewayError):
    """Malformed tool invocation or binding failure."""


class UnknownToolError(GatewayError):
    """Unknown tool identifier."""


class ApprovalError(GatewayError):
    """Base class for approval workflow errors."""


class ApprovalNotFoundError(ApprovalError):
    pass


class ApprovalStateError(ApprovalError):
    pass


class ApprovalExpiredError(ApprovalError):
    pass


class ApprovalBindingError(ApprovalError):
    pass


class ExecutionFailedError(ApprovalError):
    def __init__(self, message: str = "tool execution failed", audit_warning: str | None = None):
        super().__init__(message)
        self.audit_warning = audit_warning