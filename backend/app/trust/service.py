"""Stateless service API for the trust boundary.

The manager only creates and inspects trust-classified content. It performs
no tool execution, makes no authorization decision, performs no network I/O,
and holds no mutable global trust state.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from app.trust.exceptions import InvalidSourceMetadataError, TrustPolicyViolationError
from app.trust.models import ContentItem, Provenance, utc_now
from app.trust.policy import (
    SourceType,
    TrustLevel,
    parse_source_type,
    required_trust_for,
)


class TrustBoundaryManager:
    """Create and inspect immutable, trust-classified content.

    Trust is assigned deterministically from ``source_type`` only. Callers
    cannot request a trust level; it is always derived from the source type
    by the fixed policy table in ``app.trust.policy``.
    """

    def create_content(
        self,
        *,
        text: str,
        source_type: SourceType | str,
        source_id: str,
        acquired_at: datetime | None = None,
        content_id: UUID | str | None = None,
    ) -> ContentItem:
        """Create a validated content item with derived trust level."""
        parsed_source = parse_source_type(source_type)
        timestamp = acquired_at if acquired_at is not None else utc_now()
        provenance = Provenance(
            source_type=parsed_source,
            source_id=source_id,
            acquired_at=timestamp,
        )
        fields: dict[str, Any] = {
            "text": text,
            "trust_level": required_trust_for(parsed_source),
            "provenance": provenance,
        }
        if content_id is not None:
            fields["content_id"] = content_id
        return ContentItem(**fields)

    def create_user_instruction(
        self,
        text: str,
        *,
        source_id: str = "user_instruction",
        acquired_at: datetime | None = None,
    ) -> ContentItem:
        """Create trusted user instruction content."""
        return self.create_content(
            text=text,
            source_type=SourceType.USER_INSTRUCTION,
            source_id=source_id,
            acquired_at=acquired_at,
        )

    def create_external_document(
        self,
        text: str,
        *,
        source_id: str,
        acquired_at: datetime | None = None,
    ) -> ContentItem:
        """Create untrusted external document content."""
        return self.create_content(
            text=text,
            source_type=SourceType.EXTERNAL_DOCUMENT,
            source_id=source_id,
            acquired_at=acquired_at,
        )

    def create_webpage(
        self,
        text: str,
        *,
        source_id: str,
        acquired_at: datetime | None = None,
    ) -> ContentItem:
        """Create untrusted webpage content."""
        return self.create_content(
            text=text,
            source_type=SourceType.WEBPAGE,
            source_id=source_id,
            acquired_at=acquired_at,
        )

    def create_tool_output(
        self,
        text: str,
        *,
        source_id: str,
        acquired_at: datetime | None = None,
    ) -> ContentItem:
        """Create untrusted tool output content."""
        return self.create_content(
            text=text,
            source_type=SourceType.TOOL_OUTPUT,
            source_id=source_id,
            acquired_at=acquired_at,
        )

    def edit_text(self, item: ContentItem, new_text: str) -> ContentItem:
        """Return a new item with edited text and preserved trust metadata."""
        self._ensure_content_item(item)
        return item.copy_with_text(new_text)

    def describe(self, item: ContentItem) -> dict[str, Any]:
        """Return a JSON-compatible summary of content trust and provenance.

        The returned dictionary never includes the raw content text.
        """
        self._ensure_content_item(item)
        return {
            "content_id": str(item.content_id),
            "trust_level": item.trust_level.value,
            "source_type": item.source_type.value,
            "source_id": item.source_id,
            "acquired_at": item.acquired_at.isoformat(),
        }

    @staticmethod
    def _ensure_content_item(item: object) -> None:
        if not isinstance(item, ContentItem):
            raise TrustPolicyViolationError(
                "Operation requires a validated ContentItem."
            )

    @staticmethod
    def trust_level_for(source_type: SourceType | str) -> TrustLevel:
        """Return the policy-defined trust level for a source type."""
        return required_trust_for(parse_source_type(source_type))

    @staticmethod
    def validate_source_metadata(
        source_type: object, source_id: object
    ) -> None:
        """Validate that source metadata is well formed."""
        parse_source_type(source_type)
        if not isinstance(source_id, str) or not source_id.strip():
            raise InvalidSourceMetadataError(
                "Source reference must be a non-empty string."
            )
