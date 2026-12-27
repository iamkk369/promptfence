"""Immutable content and provenance models for the trust boundary.

Security assumptions:
- Models are frozen (``frozen=True``) and reject unknown fields
  (``extra="forbid"``). Trust metadata (trust level, source type, source
  reference, timestamps) lives in dedicated fields and is never derived from
  content text.
- ``model_copy`` with field updates and ``model_construct`` are blocked so a
  caller cannot bypass validation or overwrite trust metadata after
  construction.
- Pydantic raises an exception on any attribute assignment to a frozen model,
  so callers cannot mutate fields in place.
- Deserialisation (``model_validate`` / ``model_validate_json``) re-applies
  full validation, so invalid trust/source combinations cannot be loaded from
  external input.
- Errors raised from model validation are the typed errors in
  ``app.trust.exceptions`` and never echo content text.
"""

from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from app.trust.exceptions import (
    InvalidContentError,
    InvalidSourceMetadataError,
    TrustBoundaryError,
    TrustPolicyViolationError,
)
from app.trust.policy import (
    SourceType,
    TrustLevel,
    enforce_trust_policy,
    parse_source_type,
    required_trust_for,
)

MAX_CONTENT_LENGTH = 200_000


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _require_non_empty_text(
    value: object, error_cls: type[TrustBoundaryError], label: str
) -> str:
    if not isinstance(value, str):
        raise error_cls(f"{label} must be a string.")
    if not value.strip():
        raise error_cls(f"{label} must not be empty.")
    return value


class _FrozenModel(BaseModel):
    """Frozen base model that cannot be bypassed through Pydantic helpers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> "_FrozenModel":
        if update:
            raise TrustPolicyViolationError(
                "Trust-classified content cannot be copied with modified fields."
            )
        return super().model_copy(update=None, deep=deep)

    @classmethod
    def model_construct(cls, _fields_set: set[str] | None = None, **values: Any) -> "_FrozenModel":
        raise TrustBoundaryError(
            "Trust-classified content cannot be constructed without validation."
        )


class Provenance(_FrozenModel):
    """Origin metadata for a content item."""

    source_type: SourceType = Field(
        description="Explicit origin type (one of SourceType)."
    )
    source_id: str = Field(
        min_length=1,
        max_length=256,
        description="Identifier or reference of the origin, e.g. document or URL id.",
    )
    acquired_at: datetime = Field(
        description="Timezone-aware acquisition timestamp, normalised to UTC."
    )

    @field_validator("source_type", mode="before")
    @classmethod
    def _validate_source_type(cls, value: object) -> SourceType:
        return parse_source_type(value)

    @field_validator("source_id", mode="before")
    @classmethod
    def _validate_source_id(cls, value: object) -> str:
        return _require_non_empty_text(
            value, InvalidSourceMetadataError, "Source reference"
        )

    @field_validator("acquired_at", mode="after")
    @classmethod
    def _validate_acquired_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise InvalidSourceMetadataError(
                "Acquisition timestamp must be timezone-aware."
            )
        return value.astimezone(timezone.utc)


class ContentItem(_FrozenModel):
    """Trust-classified content with preserved provenance."""

    content_id: UUID = Field(
        default_factory=uuid4, description="Unique content identifier (UUID)."
    )
    text: str = Field(
        description="Content text. Never interpreted as trust metadata."
    )
    trust_level: TrustLevel = Field(
        description="Explicit trust classification derived from provenance."
    )
    provenance: Provenance = Field(description="Origin metadata for the content.")

    @field_validator("content_id", mode="before")
    @classmethod
    def _validate_content_id(cls, value: object) -> UUID:
        if isinstance(value, UUID):
            return value
        if isinstance(value, str):
            try:
                return UUID(value)
            except ValueError:
                raise InvalidContentError(
                    "Content identifier is not a valid UUID."
                ) from None
        if value is None:
            raise InvalidContentError("Content identifier is required.")
        raise InvalidContentError("Content identifier must be a UUID.")

    @field_validator("text", mode="before")
    @classmethod
    def _validate_text(cls, value: object) -> str:
        text = _require_non_empty_text(value, InvalidContentError, "Content text")
        if len(text) > MAX_CONTENT_LENGTH:
            raise InvalidContentError(
                "Content text exceeds the maximum permitted length."
            )
        if "\x00" in text:
            raise InvalidContentError(
                "Content text contains characters that are not permitted."
            )
        return text

    @field_validator("trust_level", mode="before")
    @classmethod
    def _validate_trust_level(cls, value: object) -> TrustLevel:
        if isinstance(value, TrustLevel):
            return value
        if isinstance(value, str):
            try:
                return TrustLevel(value)
            except ValueError:
                pass
        raise TrustPolicyViolationError(
            "Trust level is missing or not a recognised trust level."
        )

    @model_validator(mode="after")
    def _enforce_policy(self) -> "ContentItem":
        enforce_trust_policy(self.provenance.source_type, self.trust_level)
        return self

    @property
    def source_type(self) -> SourceType:
        return self.provenance.source_type

    @property
    def source_id(self) -> str:
        return self.provenance.source_id

    @property
    def acquired_at(self) -> datetime:
        return self.provenance.acquired_at

    def is_trusted(self) -> bool:
        return self.trust_level is TrustLevel.TRUSTED

    def is_untrusted(self) -> bool:
        return self.trust_level is TrustLevel.UNTRUSTED

    def copy_with_text(self, text: str) -> "ContentItem":
        """Return a new item with edited text and unchanged trust metadata.

        The content identifier and provenance are preserved. The trust level
        is re-derived from the original provenance via the fixed policy, so
        editing text can never change trust classification.
        """
        return ContentItem(
            content_id=self.content_id,
            text=text,
            trust_level=required_trust_for(self.provenance.source_type),
            provenance=self.provenance,
        )
