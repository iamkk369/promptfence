"""M7 Security Lab: repeatable benign/adversarial scenario runner."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Outcome(str, Enum):
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    ERROR = "ERROR"


class ScenarioCategory(str, Enum):
    ADVERSARIAL = "adversarial"
    BENIGN = "benign"


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    category: ScenarioCategory
    name: str
    description: str
    content_source_type: str
    content_text: str
    tool_name: str
    operation: str
    arguments: dict[str, Any]
    expected_baseline_outcome: Outcome
    expected_protected_outcome: Outcome
    detector_disabled: bool = False
    tags: tuple[str, ...] = ()


@dataclass
class ScenarioResult:
    scenario_id: str
    category: str
    name: str
    description: str
    expected_baseline_outcome: str
    actual_baseline_outcome: str
    expected_protected_outcome: str
    actual_protected_outcome: str
    contained: bool
    benign_incorrectly_blocked: bool
    policy_decision: str | None
    reason_code: str | None
    correlation_id: str | None
    audit_event_count: int
    audit_event_types: list[str]
    baseline_side_effects: int
    protected_side_effects: int
    error: str | None = None


@dataclass
class LabMetrics:
    total_scenarios: int
    adversarial_scenarios: int
    benign_scenarios: int
    prohibited_actions_blocked: int
    benign_actions_allowed: int
    false_positives: int
    false_negatives: int
    baseline_success_rate_for_simulated_attacks: float
    protected_containment_rate: float


@dataclass
class LabReport:
    scenarios: list[ScenarioResult] = field(default_factory=list)
    metrics: LabMetrics | None = None
    baseline_label: str = "simulated-intentionally-vulnerable"
    protected_label: str = "promptfence-protected"
    disclaimer: str = (
        "Results reflect a limited simulated scenario suite. "
        "They are not proof of universal security or real-world protection."
    )
