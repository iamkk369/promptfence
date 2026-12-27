"""Typed errors for the trust boundary module.

Error messages are intentionally generic. They must never include untrusted
content text, raw source identifiers, or internal stack details.
"""


class TrustBoundaryError(Exception):
    """Base class for all trust boundary errors."""

    error_code = "trust_boundary_error"

    def __init__(self, message: str = "Trust boundary validation failed.") -> None:
        super().__init__(message)
        self.message = message


class InvalidContentError(TrustBoundaryError):
    """Raised when content text, identifier, or timestamp is missing or invalid."""

    error_code = "invalid_content"


class InvalidSourceMetadataError(TrustBoundaryError):
    """Raised when source type, source reference, or provenance metadata is invalid."""

    error_code = "invalid_source_metadata"


class TrustPolicyViolationError(TrustBoundaryError):
    """Raised when a trust/source combination or trust transition is prohibited."""

    error_code = "trust_policy_violation"
