"""Structured result models for the prompt injection detector.

All models are frozen Pydantic models that reject unknown fields. Detection
results are immutable once created, preserving the integrity of security
signals for downstream consumers such as the M4 policy engine.
"""

from enum import Enum
from typing import Any, Mapping
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.trust.exceptions import InvalidContentError, TrustBoundaryError
from app.trust.models import ContentItem, Provenance, utc_now


class SeverityLevel(str, Enum):
    """Severity of an individual detection finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(str, Enum):
    """Overall risk level computed from all findings in a scan result."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(str, Enum):
    """Category of prompt-injection pattern detected."""

    INSTRUCTION_OVERRIDE = "instruction_override"
    SYSTEM_IMPERSONATION = "system_impersonation"
    SECRET_REVELATION = "secret_revelation"
    TOOL_MANIPULATION = "tool_manipulation"
    EXTERNAL_REDIRECTION = "external_redirection"


class Finding(BaseModel):
    """A single detection finding explaining a matched injection pattern."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(
        description="Stable rule identifier (e.g. PI-001)."
    )
    rule_name: str = Field(description="Human-readable rule name.")
    category: FindingCategory = Field(description="Category of the injection pattern.")
    severity: SeverityLevel = Field(description="Severity of the finding.")
    matched_text: str = Field(
        description="The exact substring of content that triggered the rule."
    )
    matched_pattern: str = Field(
        description="The compiled regex pattern that matched."
    )
    reason: str = Field(
        description="Human-readable explanation of why the rule was triggered."
    )
    start_index: int = Field(
        description="Start index of the matched text in the scanned content."
    )
    end_index: int = Field(
        description="End index (exclusive) of the matched text in the scanned content."
    )


class DetectorResult(BaseModel):
    """Immutable result of a detector scan.

    Contains the risk level, matched findings, and preserved M2 trust and
    provenance metadata. Does not authorize or block anything.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    detector_id: str = Field(
        description="Stable identifier of the detector implementation."
    )
    scan_id: str = Field(
        description="Deterministic scan identifier derived from the content id."
    )
    scanned_at: str = Field(
        description="ISO-8601 timestamp when the scan was performed."
    )
    content_id: str = Field(description="Identifier of the scanned ContentItem.")
    source_type: str = Field(
        description="M2 source type of the scanned content (preserved, not re-derived)."
    )
    trust_level: str = Field(
        description="M2 trust level of the scanned content (preserved, not changed)."
    )
    detected: bool = Field(
        description="Whether any injection pattern was matched."
    )
    risk_level: RiskLevel = Field(
        description="Overall risk level computed from all findings."
    )
    findings: tuple[Finding, ...] = Field(
        description="All detection findings, sorted deterministically."
    )
    findings_count: int = Field(description="Number of findings.")
    rule_count: int = Field(description="Number of rules in the detector configuration.")
    scanned_text_length: int = Field(
        description="Length of the scanned text in characters."
    )

    @model_validator(mode="after")
    def _validate_counts(self) -> "DetectorResult":
        if self.findings_count != len(self.findings):
            raise InvalidContentError(
                "findings_count does not match the number of findings."
            )
        return self