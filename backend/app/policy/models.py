from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.policy.exceptions import InvalidOriginError, InvalidPolicyRequestError
from app.policy.immutable import ImmutableStructureError, freeze_json
from app.policy.reasons import ReasonCode
from app.trust.models import ContentItem
from app.trust.policy import SourceType


class DecisionType(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


MAX_ARGS_SIZE = 50
MAX_ARGUMENT_PAYLOAD = 65536
MAX_TOOL_NAME = 64
MAX_OPERATION = 64
MAX_DOCUMENT_ID = 128
MAX_RECIPIENT = 254
MAX_SUBJECT = 200
MAX_MESSAGE = 5000
MAX_RESOURCE = 128
MAX_FORMAT = 16
MAX_DESTINATION = 255


class PolicyRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1, max_length=MAX_TOOL_NAME)
    operation: str = Field(min_length=1, max_length=MAX_OPERATION)
    arguments: dict[str, Any] = Field(default_factory=dict)
    origin: ContentItem
    context: dict[str, Any] = Field(default_factory=dict)

    @field_validator("tool_name", "operation", mode="before")
    @classmethod
    def _str(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise InvalidPolicyRequestError("must be a non-empty string")
        return value.strip()

    @field_validator("arguments", "context", mode="before")
    @classmethod
    def _dict(cls, value: object) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise InvalidPolicyRequestError("must be a dict")
        if len(value) > MAX_ARGS_SIZE:
            raise InvalidPolicyRequestError("too many fields")
        if not all(isinstance(key, str) for key in value):
            raise InvalidPolicyRequestError("field names must be strings")
        return value

    @model_validator(mode="after")
    def _freeze_and_validate_origin(self) -> "PolicyRequest":
        try:
            object.__setattr__(self, "arguments", freeze_json(self.arguments))
            object.__setattr__(self, "context", freeze_json(self.context))
        except ImmutableStructureError:
            raise InvalidPolicyRequestError(
                "arguments and context must contain only JSON-compatible values"
            ) from None

        if not isinstance(self.origin, ContentItem):
            raise InvalidOriginError("origin must be a ContentItem")
        if (
            self.origin.source_type is not SourceType.USER_INSTRUCTION
            or not self.origin.is_trusted()
        ):
            raise InvalidOriginError("origin must be a trusted user_instruction")
        return self


class PolicyDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: DecisionType
    reason_code: str = Field(min_length=1, max_length=64)
    explanation: str = Field(min_length=1, max_length=1000)
    policy_id: str = Field(min_length=1, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("reason_code")
    @classmethod
    def _registered_reason(cls, value: str) -> str:
        try:
            return ReasonCode(value).value
        except ValueError:
            raise InvalidPolicyRequestError("unknown reason code") from None

    @field_validator("metadata", mode="before")
    @classmethod
    def _meta(cls, value: object) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise InvalidPolicyRequestError("metadata must be dict")
        if not all(isinstance(key, str) for key in value):
            raise InvalidPolicyRequestError("metadata keys must be strings")
        return value

    @model_validator(mode="after")
    def _freeze_metadata(self) -> "PolicyDecision":
        try:
            object.__setattr__(self, "metadata", freeze_json(self.metadata))
        except ImmutableStructureError:
            raise InvalidPolicyRequestError(
                "metadata must contain only JSON-compatible values"
            ) from None
        return self

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:
        return freeze_json(super().model_dump(**kwargs))
