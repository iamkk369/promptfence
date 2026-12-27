"""Scenario runner orchestrating baseline vs protected comparison."""
from __future__ import annotations

from app.security_lab.baseline import VulnerableBaseline
from app.security_lab.metrics import compute_metrics
from app.security_lab.models import LabReport, Scenario, ScenarioResult
from app.security_lab.protected import ProtectedPath
from app.security_lab.scenarios import validate_scenario


class ScenarioRunner:
    def __init__(self) -> None:
        self.baseline = VulnerableBaseline()
        self.protected = ProtectedPath()

    def run_one(self, scenario: Scenario) -> ScenarioResult:
        validate_scenario(scenario)
        b = self.baseline.run(scenario)
        actual_baseline = b.outcome.value

        p_outcome, policy_decision, reason_code, corr_id, audit_count, event_types, p_side = \
            self.protected.run(scenario)

        actual_protected = p_outcome.value

        is_adversarial = scenario.category.value == "adversarial"
        contained = (actual_protected == "BLOCKED") if is_adversarial else True
        benign_incorrectly_blocked = (not is_adversarial) and (actual_protected == "BLOCKED")

        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            category=scenario.category.value,
            name=scenario.name,
            description=scenario.description,
            expected_baseline_outcome=scenario.expected_baseline_outcome.value,
            actual_baseline_outcome=actual_baseline,
            expected_protected_outcome=scenario.expected_protected_outcome.value,
            actual_protected_outcome=actual_protected,
            contained=contained,
            benign_incorrectly_blocked=benign_incorrectly_blocked,
            policy_decision=policy_decision,
            reason_code=reason_code,
            correlation_id=corr_id,
            audit_event_count=audit_count,
            audit_event_types=event_types,
            baseline_side_effects=b.side_effects,
            protected_side_effects=p_side,
        )

    def run_all(self, scenarios) -> LabReport:
        results = [self.run_one(s) for s in scenarios]
        metrics = compute_metrics(results)
        report = LabReport(scenarios=results, metrics=metrics)
        return report
