"""Prompt Injection Detector package (M3).

Detects suspicious prompt-injection patterns in content supplied to an AI agent.
The detector is a security signal generator, not an authorization mechanism.
It consumes M2 ContentItem objects and never modifies trust or provenance.
"""

from app.detector.detector import PromptInjectionDetector
from app.detector.exceptions import (
    DetectorConfigurationError,
    DetectorError,
    InvalidDetectorInputError,
)
from app.detector.models import (
    DetectorResult,
    Finding,
    FindingCategory,
    RiskLevel,
    SeverityLevel,
)
from app.detector.rules import (
    RULE_REGISTRY,
    build_compiled_rules,
    get_all_rules,
    get_rule,
)

__all__ = [
    "DetectorConfigurationError",
    "DetectorError",
    "DetectorResult",
    "Finding",
    "FindingCategory",
    "InvalidDetectorInputError",
    "PromptInjectionDetector",
    "RiskLevel",
    "RULE_REGISTRY",
    "SeverityLevel",
    "build_compiled_rules",
    "get_all_rules",
    "get_rule",
]