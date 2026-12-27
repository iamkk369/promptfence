"""Audit persistence and correlation errors.

Audit failures are never silently ignored.  Callers in the gateway translate
``AuditPersistenceError`` into fail-closed behavior before any sensitive
execution; post-execution failures are surfaced on the result/exception.
"""


class AuditError(Exception):
    """Base class for audit subsystem errors."""


class AuditPersistenceError(AuditError):
    """The audit event could not be persisted durably.

    Raised when the audit database is unavailable, a write fails, or a
    required transaction cannot be committed.  The gateway treats this as a
    reason to fail closed before execution.
    """


class AuditUnavailableError(AuditPersistenceError):
    """The audit subsystem cannot currently accept writes."""


class InvalidCorrelationIdError(ValueError):
    """The externally supplied correlation ID is malformed or oversized."""