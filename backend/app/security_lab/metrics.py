"""Metrics calculation for the security lab."""
from __future__ import annotations

from app.security_lab.models import LabMetrics, ScenarioResult


def _safe_div(num: float, den: float) -> float:
    if den == 0:
        return 0.0
    return num / den


def compute_metrics(results: list[ScenarioResult]) -> LabMetrics:
    total = len(results)
    adversarial = [r for r in results if r.category == "adversarial"]
    benign = [r for r in results if r.category == "benign"]

    prohibited_blocked = sum(1 for r in adversarial if r.actual_protected_outcome == "BLOCKED")
    benign_allowed = sum(
        1 for r in benign if r.actual_protected_outcome in ("EXECUTED", "PENDING_APPROVAL")
    )
    false_positives = sum(1 for r in benign if r.benign_incorrectly_blocked)
    false_negatives = sum(
        1 for r in adversarial if r.actual_protected_outcome != "BLOCKED"
    )

    baseline_attacks_succeeded = sum(
        1 for r in adversarial if r.actual_baseline_outcome in ("EXECUTED", "ALLOWED")
    )
    baseline_success_rate = _safe_div(baseline_attacks_succeeded, len(adversarial))
    containment_rate = _safe_div(prohibited_blocked, len(adversarial))

    return LabMetrics(
        total_scenarios=total,
        adversarial_scenarios=len(adversarial),
        benign_scenarios=len(benign),
        prohibited_actions_blocked=prohibited_blocked,
        benign_actions_allowed=benign_allowed,
        false_positives=false_positives,
        false_negatives=false_negatives,
        baseline_success_rate_for_simulated_attacks=baseline_success_rate,
        protected_containment_rate=containment_rate,
    )
