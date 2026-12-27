"""Request correlation IDs.

Generated IDs are UUIDv4 strings.  Externally supplied IDs are validated:
they must be a UUID or a short opaque token containing only conservative
characters.  Oversized or structurally unsafe values are rejected rather
than trusted, stored, or echoed.  Missing values are replaced with a fresh
UUID before any audit or policy work starts.
"""

from __future__ import annotations

import re
import uuid
from typing import Optional

from app.audit.errors import InvalidCorrelationIdError

MAX_CORRELATION_LENGTH = 64

# Conservative opaque token: no whitespace, controls, path separators, or
# HTML/metacharacters that could be abused by downstream consumers.
_OPAQUE_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,%d}$" % MAX_CORRELATION_LENGTH)


def generate_correlation_id() -> str:
    """Return a new canonical UUIDv4 correlation ID."""
    return str(uuid.uuid4())


def normalize_correlation_id(value: Optional[str]) -> str:
    """Return a safe correlation ID, generating one when missing.

    Raises:
        InvalidCorrelationIdError: when a supplied ID is not a string, is
            oversized, contains unsafe characters, or is otherwise malformed.
    """
    if value is None:
        return generate_correlation_id()
    if not isinstance(value, str):
        raise InvalidCorrelationIdError("correlation id must be a string")

    if value != value.strip():
        raise InvalidCorrelationIdError("correlation id must not contain surrounding whitespace")
    if value == "":
        return generate_correlation_id()
    if len(value) > MAX_CORRELATION_LENGTH:
        raise InvalidCorrelationIdError("correlation id exceeds the maximum length")
    if _OPAQUE_CORRELATION_RE.fullmatch(value) is None:
        raise InvalidCorrelationIdError("correlation id contains unsupported characters")

    # Canonicalize UUID input while preserving safe opaque tokens.
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError):
        return value


def correlation_id_is_valid(value: object) -> bool:
    """Return True when *value* can be normalized without replacement."""
    if value is None:
        return True
    try:
        normalize_correlation_id(value)  # type: ignore[arg-type]
        return True
    except InvalidCorrelationIdError:
        return False