"""Trust Boundary Manager package (M2).

Preserves the distinction between trusted instructions and untrusted external
content using explicit source metadata and a fixed, deterministic policy.
"""

from app.trust.exceptions import (
    InvalidContentError,
    InvalidSourceMetadataError,
    TrustBoundaryError,
    TrustPolicyViolationError,
)
from app.trust.models import ContentItem, Provenance, utc_now
from app.trust.policy import (
    EXTERNAL_SOURCE_TYPES,
    TRUST_POLICY,
    SourceType,
    TrustLevel,
    enforce_trust_policy,
    required_trust_for,
)
from app.trust.service import TrustBoundaryManager

__all__ = [
    "ContentItem",
    "EXTERNAL_SOURCE_TYPES",
    "InvalidContentError",
    "InvalidSourceMetadataError",
    "Provenance",
    "SourceType",
    "TRUST_POLICY",
    "TrustBoundaryError",
    "TrustBoundaryManager",
    "TrustLevel",
    "TrustPolicyViolationError",
    "enforce_trust_policy",
    "required_trust_for",
    "utc_now",
]
