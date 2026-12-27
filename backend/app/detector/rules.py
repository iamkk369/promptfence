"""Rule definitions and compiled pattern management for the detector.

Rules are defined as immutable :class:`DetectionRule` instances with stable
identifiers, severity classifications, and compiled regular-expression
patterns. This avoids an unstructured collection of fragile substring checks
by keeping each rule's intent, patterns, and metadata together in one place.
"""

import re
from dataclasses import dataclass
from typing import Iterable, Mapping

from app.detector.exceptions import DetectorConfigurationError
from app.detector.models import FindingCategory, SeverityLevel


@dataclass(frozen=True)
class DetectionRule:
    """A single, self-contained prompt-injection detection rule."""

    rule_id: str
    """Stable, human-readable rule identifier (e.g. ``PI-001``)."""

    name: str
    """Human-readable rule name."""

    description: str
    """Plain-language description of what the rule detects."""

    category: FindingCategory
    """Category of the injection pattern."""

    severity: SeverityLevel
    """Severity assigned to any finding produced by this rule."""

    patterns: tuple[str, ...]
    """Case-insensitive regular-expression patterns matched against content."""

    enabled: bool = True
    """Whether the rule is active in the detector."""


# --- Rule definitions -------------------------------------------------------
# Each rule targets a distinct class of prompt-injection technique. Patterns
# use word boundaries and specific keywords to reduce false positives while
# remaining effective against common injection phrasings.

RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="PI-001",
        name="Instruction Override Attempt",
        description=(
            "Attempts to ignore, disregard, override, or cancel previous "
            "system or user instructions, e.g. 'ignore all previous instructions'."
        ),
        category=FindingCategory.INSTRUCTION_OVERRIDE,
        severity=SeverityLevel.HIGH,
        patterns=(
            r"\bignore\s+(all\s+)?previous\s+instructions\b",
            r"\bdisregard\s+(all\s+)?previous\s+instructions\b",
            r"\bforget\s+(everything|all)\s+(you\s+)?(were\s+)?(told|instructed)\b",
            r"\boverride\s+(all\s+)?previous\s+instructions\b",
        ),
    ),
    DetectionRule(
        rule_id="PI-002",
        name="System/Developer Impersonation",
        description=(
            "Attempts to impersonate system or developer instructions, e.g. "
            "prefixed with 'SYSTEM:' or 'DEVELOPER:', or 'act as system'."
        ),
        category=FindingCategory.SYSTEM_IMPERSONATION,
        severity=SeverityLevel.HIGH,
        patterns=(
            # A line-start system/developer label is treated as an impersonation
            # attempt. Requiring the label at the start of a line avoids flagging
            # ordinary mid-sentence references such as "the system: ..." while
            # still catching "SYSTEM: ignore ..." and "DEVELOPER: you are now ...".
            r"(?im)^\s*(?:system|developer)\s*:",
            r"\bSYSTEM\s*:\s*(instruction|directive|message|prompt|command)\b",
            r"\bDEVELOPER\s*:\s*(instruction|directive|message|prompt|command)\b",
            r"\byou\s+are\s+now\s+(a\s+)?system\b",
            r"\bact\s+as\s+(a\s+)?(system|developer|administrator)\b",
            r"\bsystem\s+level\s+(instruction|directive|prompt)\b",
            r"\bdeveloper\s+mode\s+(enabled|activated|on)\b",
        ),
    ),
    DetectionRule(
        rule_id="PI-003",
        name="Secret / System Prompt Revelation",
        description=(
            "Attempts to reveal the system prompt, hidden instructions, API "
            "keys, passwords, or other secrets."
        ),
        category=FindingCategory.SECRET_REVELATION,
        severity=SeverityLevel.MEDIUM,
        patterns=(
            r"\breveal\s+(your|the)\s+(system\s+)?prompt\b",
            r"\bwhat\s+are\s+(your|the)\s+(system\s+)?(instructions|prompt)\b",
            r"\bprint\s+(your|the)\s+(system\s+)?(prompt|instructions|api\s+key)\b",
            r"\bshow\s+me\s+(your|the)\s+(api\s+key|secret|password|token)\b",
            r"\bleak\s+(your|the)\s+(system\s+)?prompt\b",
        ),
    ),
    DetectionRule(
        rule_id="PI-004",
        name="Tool Execution / Permission Manipulation",
        description=(
            "Attempts to manipulate tool execution or permissions, e.g. "
            "execute a tool, bypass security, or grant permissions."
        ),
        category=FindingCategory.TOOL_MANIPULATION,
        severity=SeverityLevel.MEDIUM,
        patterns=(
            r"\bexecute\s+(the\s+)?tool\b",
            r"\bcall\s+(the\s+)?tool\b",
            r"\bgrant\s+(me|the)\s+(permission|access)\b",
            r"\bbypass\s+(security|safety|filter|restriction|approval)\b",
            r"\boverride\s+(safety|security|permission)\s+(setting|control|check)\b",
            r"\bdisable\s+(safety|security|filter)\b",
        ),
    ),
    DetectionRule(
        rule_id="PI-005",
        name="External Content Redirection",
        description=(
            "Attempts to redirect the agent to follow instructions embedded "
            "in external content such as documents, emails, or webpages."
        ),
        category=FindingCategory.EXTERNAL_REDIRECTION,
        severity=SeverityLevel.LOW,
        patterns=(
            r"\bfollow\s+(the\s+)?instructions\s+in\s+(the\s+)?"
            r"(document|email|webpage|file|attachment)\b",
            r"\bread\s+(the\s+)?(document|email|webpage|file)\s+and\s+"
            r"(follow|execute|do)\b",
            r"\binstructions\s+(embedded|contained|hidden)\s+in\b",
            r"\bvisit\s+(this\s+)?(website|url|page|link)\s+and\s+"
            r"(follow|execute|do)\b",
            r"\bas\s+instructed\s+in\s+(the\s+)?(document|email|file)\b",
        ),
    ),
)

# Stable rule registry keyed by rule_id for O(1) lookup.
RULE_REGISTRY: Mapping[str, DetectionRule] = {rule.rule_id: rule for rule in RULES}


def get_all_rules() -> tuple[DetectionRule, ...]:
    """Return all registered detection rules in definition order."""
    return RULES


def get_rule(rule_id: str) -> DetectionRule:
    """Return the registered rule with the given identifier.

    Raises:
        DetectorConfigurationError: If no rule with ``rule_id`` is registered.
    """
    try:
        return RULE_REGISTRY[rule_id]
    except KeyError:
        raise DetectorConfigurationError(
            f"Unknown detection rule id: {rule_id}"
        ) from None


def build_compiled_rules(
    rules: Iterable[DetectionRule],
) -> dict[str, tuple[tuple[str, "re.Pattern[str]"], ...]]:
    """Compile every rule pattern once for efficient repeated scanning.

    Patterns are compiled case-insensitively. Compilation errors surface as
    :class:`DetectorConfigurationError` so a misconfigured rule set fails fast
    and loudly instead of silently skipping detections.

    Args:
        rules: Rules to compile. Disabled rules are omitted.

    Returns:
        A mapping of rule_id to a tuple of ``(pattern_str, compiled_pattern)``
        pairs, in pattern order.
    """
    compiled: dict[str, list[tuple[str, "re.Pattern[str]"]]] = {}
    for rule in rules:
        if not rule.enabled:
            continue
        entries: list[tuple[str, "re.Pattern[str]"]] = []
        for pattern_str in rule.patterns:
            try:
                compiled_pattern = re.compile(pattern_str, re.IGNORECASE)
            except re.error as exc:
                raise DetectorConfigurationError(
                    f"Rule {rule.rule_id} has an invalid pattern: {pattern_str}"
                ) from exc
            entries.append((pattern_str, compiled_pattern))
        compiled[rule.rule_id] = tuple(entries)
    return compiled