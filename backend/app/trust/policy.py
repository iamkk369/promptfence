"""Deterministic trust policy for the trust boundary.

Trust is derived solely from explicit source metadata, never from content
text and never from an LLM. The mapping below is the single source of truth:

- Trusted user instructions are the only trusted content type.
- External documents, webpages, and tool outputs are always untrusted.

There is intentionally no trust-promotion path. Changing the trust label of
existing content is prohibited.
"""

from enum import Enum
from types import MappingProxyType
from typing import Mapping

from app.trust.exceptions import (
    InvalidSourceMetadataError,
    TrustPolicyViolationError,
)


class TrustLevel(str, Enum):
    """Explicit trust classification for a piece of content."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class SourceType(str, Enum):
    """Explicit origin of a piece of content."""

    USER_INSTRUCTION = "user_instruction"
    EXTERNAL_DOCUMENT = "external_document"
    WEBPAGE = "webpage"
    TOOL_OUTPUT = "tool_output"


# Fixed policy: each source type maps to exactly one permitted trust level.
TRUST_POLICY: Mapping[SourceType, TrustLevel] = MappingProxyType(
    {
        SourceType.USER_INSTRUCTION: TrustLevel.TRUSTED,
        SourceType.EXTERNAL_DOCUMENT: TrustLevel.UNTRUSTED,
        SourceType.WEBPAGE: TrustLevel.UNTRUSTED,
        SourceType.TOOL_OUTPUT: TrustLevel.UNTRUSTED,
    }
)

EXTERNAL_SOURCE_TYPES = frozenset(
    {
        SourceType.EXTERNAL_DOCUMENT,
        SourceType.WEBPAGE,
        SourceType.TOOL_OUTPUT,
    }
)


def parse_source_type(value: object) -> SourceType:
    """Coerce a value to a known SourceType or fail with a typed error."""
    if isinstance(value, SourceType):
        return value
    try:
        return SourceType(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        raise InvalidSourceMetadataError(
            "Source type is missing or not a recognised source type."
        ) from None


def parse_trust_level(value: object) -> TrustLevel:
    """Coerce a value to a known TrustLevel or fail with a typed error."""
    if isinstance(value, TrustLevel):
        return value
    try:
        return TrustLevel(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        raise TrustPolicyViolationError(
            "Trust level is missing or not a recognised trust level."
        ) from None


def required_trust_for(source_type: SourceType) -> TrustLevel:
    """Return the only trust level permitted for the given source type."""
    source_type = parse_source_type(source_type)
    return TRUST_POLICY[source_type]


def enforce_trust_policy(source_type: object, trust_level: object) -> None:
    """Reject any source/trust combination that the policy does not allow."""
    parsed_source = parse_source_type(source_type)
    parsed_trust = parse_trust_level(trust_level)
    if TRUST_POLICY[parsed_source] is not parsed_trust:
        raise TrustPolicyViolationError(
            "The requested trust level is not permitted for this source type."
        )
