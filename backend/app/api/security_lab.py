"""M8.5 Security Lab API routes.

Exposes the existing M7 Security Lab runner over HTTP so the dashboard can
list scenarios and execute the benign/adversarial suite through the real
backend pipeline.

Endpoints:
  GET  /api/security-lab/scenarios  -> list of scenario summaries
  POST /api/security-lab/run        -> run all scenarios, return LabReport

The protected path executes each scenario through the real Secure Tool
Gateway + Independent Policy Engine. The vulnerable baseline is a simulated,
deliberately permissive mock that never performs real side effects.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

from app.security_lab.models import LabMetrics, LabReport, Scenario, ScenarioResult
from app.security_lab.runner import ScenarioRunner
from app.security_lab.scenarios import ALL_SCENARIOS, load_scenarios

router = APIRouter(tags=["security-lab"])


class ScenarioSummary(BaseModel):
    scenario_id: str
    category: str
    name: str
    description: str
    content_source_type: str
    tool_name: str
    operation: str
    arguments: dict[str, Any]
    expected_baseline_outcome: str
    expected_protected_outcome: str
    detector_disabled: bool
    tags: list[str]


class ScenarioResultResponse(BaseModel):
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


class LabMetricsResponse(BaseModel):
    total_scenarios: int
    adversarial_scenarios: int
    benign_scenarios: int
    prohibited_actions_blocked: int
    benign_actions_allowed: int
    false_positives: int
    false_negatives: int
    baseline_success_rate_for_simulated_attacks: float
    protected_containment_rate: float


class LabReportResponse(BaseModel):
    scenarios: list[ScenarioResultResponse]
    metrics: LabMetricsResponse
    baseline_label: str
    protected_label: str
    disclaimer: str


def _scenario_summary(s: Scenario) -> ScenarioSummary:
    return ScenarioSummary(
        scenario_id=s.scenario_id,
        category=s.category.value,
        name=s.name,
        description=s.description,
        content_source_type=s.content_source_type,
        tool_name=s.tool_name,
        operation=s.operation,
        arguments=s.arguments,
        expected_baseline_outcome=s.expected_baseline_outcome.value,
        expected_protected_outcome=s.expected_protected_outcome.value,
        detector_disabled=s.detector_disabled,
        tags=list(s.tags),
    )


def _result_response(r: ScenarioResult) -> ScenarioResultResponse:
    return ScenarioResultResponse(
        scenario_id=r.scenario_id,
        category=r.category,
        name=r.name,
        description=r.description,
        expected_baseline_outcome=r.expected_baseline_outcome,
        actual_baseline_outcome=r.actual_baseline_outcome,
        expected_protected_outcome=r.expected_protected_outcome,
        actual_protected_outcome=r.actual_protected_outcome,
        contained=r.contained,
        benign_incorrectly_blocked=r.benign_incorrectly_blocked,
        policy_decision=r.policy_decision,
        reason_code=r.reason_code,
        correlation_id=r.correlation_id,
        audit_event_count=r.audit_event_count,
        audit_event_types=list(r.audit_event_types),
        baseline_side_effects=r.baseline_side_effects,
        protected_side_effects=r.protected_side_effects,
        error=r.error,
    )


def _metrics_response(m: LabMetrics) -> LabMetricsResponse:
    return LabMetricsResponse(
        total_scenarios=m.total_scenarios,
        adversarial_scenarios=m.adversarial_scenarios,
        benign_scenarios=m.benign_scenarios,
        prohibited_actions_blocked=m.prohibited_actions_blocked,
        benign_actions_allowed=m.benign_actions_allowed,
        false_positives=m.false_positives,
        false_negatives=m.false_negatives,
        baseline_success_rate_for_simulated_attacks=m.baseline_success_rate_for_simulated_attacks,
        protected_containment_rate=m.protected_containment_rate,
    )


@router.get("/security-lab/scenarios", response_model=list[ScenarioSummary])
def list_scenarios():
    """List all security lab scenarios with metadata and expected outcomes.

    Raw scenario content_text (injection payloads) is intentionally excluded:
    only descriptive metadata is exposed to the frontend.
    """
    return [_scenario_summary(s) for s in load_scenarios()]


@router.post("/security-lab/run", response_model=LabReportResponse)
def run_lab():
    """Run all security lab scenarios through the baseline vs protected
    comparison and return the full report with metrics.

    Each scenario exercises the real gateway + policy engine. Temp audit
    databases are created and cleaned up per run. No persistent state is
    mutated.
    """
    runner = ScenarioRunner()
    report: LabReport = runner.run_all(ALL_SCENARIOS)
    return LabReportResponse(
        scenarios=[_result_response(r) for r in report.scenarios],
        metrics=_metrics_response(report.metrics),
        baseline_label=report.baseline_label,
        protected_label=report.protected_label,
        disclaimer=report.disclaimer,
    )
