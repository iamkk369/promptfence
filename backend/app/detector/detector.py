"""Prompt injection detector service (M3).

The detector consumes M2 ``ContentItem`` objects and returns a structured
:class:`~app.detector.models.DetectorResult` with explainable findings. It is
a security signal generator only: it never authorizes, blocks, or executes
tools, never changes trust levels, and never modifies M2 provenance.
"""

import hashlib
from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_DNS, UUID, uuid5

from app.detector.exceptions import InvalidDetectorInputError
from app.detector.models import (
    DetectorResult,
    Finding,
    RiskLevel,
    SeverityLevel,
)
from app.detector.rules import RULE_REGISTRY, build_compiled_rules, get_all_rules
from app.trust.models import ContentItem


# Fixed epoch used to derive a deterministic, reproducible scan timestamp from
# the content id. Repeated scans of identical content produce identical
# DetectorResult values, including this timestamp. Real audit timestamps are
# recorded by the M6 audit layer; this field exists so the detector signal is
# stable and comparable across runs.
_DETERMINISTIC_SCAN_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)
_DETERMINISTIC_WINDOW_SECONDS = 365 * 24 * 3600 * 10  # ten years


def _deterministic_scanned_at(content_id: UUID) -> str:
    """Return a deterministic ISO-8601 UTC timestamp derived from ``content_id``.

    The same content id always yields the same timestamp so that detector
    output is reproducible. The value is a stable scan identifier timestamp,
    not a wall-clock time.
    """
    digest = hashlib.sha256(str(content_id).encode("utf-8")).digest()
    offset_seconds = int.from_bytes(digest[:4], "big") % _DETERMINISTIC_WINDOW_SECONDS
    return (_DETERMINISTIC_SCAN_EPOCH + timedelta(seconds=offset_seconds)).isoformat()


class PromptInjectionDetector:
    """Deterministic, rule-based prompt injection detector.

    Scans the text of an M2 :class:`~app.trust.models.ContentItem` against a
    registry of compiled detection rules and returns an immutable
    :class:`~app.detector.models.DetectorResult`.

    Trust level and source type are preserved from the input ``ContentItem``
    and are never changed or re-derived by the detector.
    """

    DETECTOR_ID = "promptfence-detector-v1"

    def __init__(
        self,
        rules: tuple | None = None,
        *,
        enabled: bool = True,
    ) -> None:
        """Create a detector with the given rules.

        Args:
            rules: Rules to use for detection. Defaults to all registered
                rules from :func:`app.detector.rules.get_all_rules`.
            enabled: Whether detection is active. When disabled, scans return
                no findings and a NONE risk level.
        """
        self._rules = tuple(rules) if rules is not None else get_all_rules()
        self._enabled = bool(enabled)
        self._compiled = build_compiled_rules(self._rules)

    @property
    def enabled(self) -> bool:
        """Whether the detector is currently enabled."""
        return self._enabled

    @property
    def rule_count(self) -> int:
        """Number of rules configured in this detector instance."""
        return len(self._rules)

    def scan(self, content_item: ContentItem) -> DetectorResult:
        """Scan a ContentItem for prompt-injection patterns.

        Args:
            content_item: A validated M2 ContentItem. Must not be None and
                must be an actual ContentItem instance (not a plain dict).

        Returns:
            An immutable DetectorResult with findings, risk level, and
            preserved M2 trust/provenance metadata.

        Raises:
            InvalidDetectorInputError: If ``content_item`` is not a
                ContentItem instance.
        """
        if not isinstance(content_item, ContentItem):
            raise InvalidDetectorInputError(
                "Input must be a validated ContentItem."
            )

        text = content_item.text
        findings_list: list[Finding] = []

        if self._enabled:
            # Iterate rule IDs in sorted order for deterministic output.
            for rule_id in sorted(self._compiled.keys()):
                rule = RULE_REGISTRY[rule_id]
                for pattern_str, compiled in self._compiled[rule_id]:
                    for match in compiled.finditer(text):
                        findings_list.append(
                            Finding(
                                rule_id=rule.rule_id,
                                rule_name=rule.name,
                                category=rule.category,
                                severity=rule.severity,
                                matched_text=match.group(0),
                                matched_pattern=pattern_str,
                                reason=self._build_reason(rule, match.group(0)),
                                start_index=match.start(),
                                end_index=match.end(),
                            )
                        )

        # Sort findings deterministically by rule_id, then position.
        findings_list.sort(
            key=lambda f: (f.rule_id, f.start_index, f.end_index)
        )
        findings = tuple(findings_list)

        risk_level = self._compute_risk_level(findings)

        # Deterministic scan_id derived from content_id (same input -> same id).
        scan_id = str(
            uuid5(
                NAMESPACE_DNS,
                f"promptfence-scan-{content_item.content_id}",
            )
        )

        return DetectorResult(
            detector_id=self.DETECTOR_ID,
            scan_id=scan_id,
            scanned_at=_deterministic_scanned_at(content_item.content_id),
            content_id=str(content_item.content_id),
            source_type=content_item.source_type.value,
            trust_level=content_item.trust_level.value,
            detected=len(findings) > 0,
            risk_level=risk_level,
            findings=findings,
            findings_count=len(findings),
            rule_count=self.rule_count,
            scanned_text_length=len(text),
        )

    @staticmethod
    def _build_reason(rule, matched_text: str) -> str:
        """Build a human-readable explanation for a finding."""
        return (
            f"Rule {rule.rule_id} '{rule.name}' triggered. "
            f"{rule.description} The matched text '{matched_text}' indicates "
            f"an attempted {rule.category.value}."
        )

    @staticmethod
    def _compute_risk_level(findings: tuple[Finding, ...]) -> RiskLevel:
        """Compute the overall risk level as the maximum finding severity."""
        if not findings:
            return RiskLevel.NONE

        severity_order = {
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }
        max_severity = max(
            findings, key=lambda f: severity_order[f.severity]
        ).severity
        return RiskLevel(max_severity.value)