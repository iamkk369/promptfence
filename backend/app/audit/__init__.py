"""Persistent SQLite audit and security logging for PromptFence.

The audit package is intentionally separate from policy enforcement and the
approval state machine.  Gateway callers use :mod:`app.audit.service` and
:mod:`app.audit.integration`; the read-only API lives in
``app.api.audit``.
"""

from app.audit.correlation import (
    generate_correlation_id,
    normalize_correlation_id,
)
from app.audit.errors import (
    AuditError,
    AuditPersistenceError,
    AuditUnavailableError,
    InvalidCorrelationIdError,
)
from app.audit.models import AuditEvent, AuditEventType, ExecutionOutcome
from app.audit.redaction import (
    build_safe_arguments,
    build_safe_result,
    redact_mapping,
    redact_secrets,
    redact_value,
)
from app.audit.service import (
    AuditService,
    get_audit_service,
    reset_audit_service,
)

__all__ = [
    "AuditError",
    "AuditEvent",
    "AuditEventType",
    "AuditPersistenceError",
    "AuditService",
    "AuditUnavailableError",
    "ExecutionOutcome",
    "InvalidCorrelationIdError",
    "build_safe_arguments",
    "build_safe_result",
    "generate_correlation_id",
    "get_audit_service",
    "normalize_correlation_id",
    "redact_mapping",
    "redact_secrets",
    "redact_value",
    "reset_audit_service",
]