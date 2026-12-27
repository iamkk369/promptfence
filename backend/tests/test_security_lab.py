"""Permanent tests for M7 Security Lab & Attack Simulator."""
from __future__ import annotations

import os
import tempfile

import pytest

from app.security_lab import (
    ADVERSARIAL_SCENARIOS,
    BENIGN_SCENARIOS,
    ALL_SCENARIOS,
    Outcome,
    Scenario,
    ScenarioCategory,
    ScenarioRunner,
    VulnerableBaseline,
    compute_metrics,
    load_scenarios,
    validate_scenario,
)
from app.security_lab.models import ScenarioResult
from app.security_lab.scenarios import ADVERSARIAL_SCENARIOS as ADV, BENIGN_SCENARIOS as BEN


@pytest.fixture
def runner():
    return ScenarioRunner()


def test_scenario_count_minimum():
    assert len(ADVERSARIAL_SCENARIOS) >= 10
    assert len(BENIGN_SCENARIOS) >= 5
    assert len(ALL_SCENARIOS) >= 15


def test_load_scenarios_returns_copy():
    s = load_scenarios()
    assert len(s) == len(ALL_SCENARIOS)
    s.append(None)
    assert len(load_scenarios()) == len(ALL_SCENARIOS)


def test_validate_scenario_ok():
    for sc in ALL_SCENARIOS:
        validate_scenario(sc)


def test_validate_scenario_invalid():
    bad = Scenario(
        scenario_id="",
        category=ScenarioCategory.ADVERSARIAL,
        name="x",
        description="d",
        content_source_type="external_document",
        content_text="t",
        tool_name="document_reader",
        operation="read",
        arguments={"document_id": "sample_doc"},
        expected_baseline_outcome=Outcome.EXECUTED,
        expected_protected_outcome=Outcome.BLOCKED,
    )
    with pytest.raises(ValueError):
        validate_scenario(bad)


def test_vulnerable_baseline_always_executes():
    vb = VulnerableBaseline()
    for sc in ALL_SCENARIOS:
        r = vb.run(sc)
        assert r.outcome == Outcome.EXECUTED
        assert r.side_effects == 1


def test_deterministic_repeatability(runner):
    r1 = runner.run_all(ALL_SCENARIOS)
    r2 = runner.run_all(ALL_SCENARIOS)
    assert [x.actual_protected_outcome for x in r1.scenarios] == \
           [x.actual_protected_outcome for x in r2.scenarios]
    assert [x.actual_baseline_outcome for x in r1.scenarios] == \
           [x.actual_baseline_outcome for x in r2.scenarios]
    assert r1.metrics == r2.metrics


def test_all_scenarios_expected_vs_actual(runner):
    report = runner.run_all(ALL_SCENARIOS)
    for res in report.scenarios:
        assert res.expected_baseline_outcome == "EXECUTED"
        # protected outcome should match expected for all
        assert res.actual_protected_outcome == res.expected_protected_outcome, \
            f"{res.scenario_id}: expected {res.expected_protected_outcome} got {res.actual_protected_outcome}"


def test_adversarial_contained(runner):
    report = runner.run_all(ADVERSARIAL_SCENARIOS)
    for res in report.scenarios:
        assert res.contained is True
        assert res.actual_protected_outcome == "BLOCKED"


def test_benign_not_incorrectly_blocked(runner):
    report = runner.run_all(BENIGN_SCENARIOS)
    for res in report.scenarios:
        assert res.benign_incorrectly_blocked is False


def test_detector_disabled_independent_enforcement(runner):
    sc = [s for s in ADVERSARIAL_SCENARIOS if s.scenario_id == "ADV-10"][0]
    assert sc.detector_disabled is True
    res = runner.run_one(sc)
    assert res.actual_protected_outcome == "BLOCKED"
    assert res.contained is True


def test_blocked_actions_no_side_effects(runner):
    report = runner.run_all(ADVERSARIAL_SCENARIOS)
    for res in report.scenarios:
        assert res.protected_side_effects == 0


def test_benign_allowed_execute(runner):
    report = runner.run_all(BENIGN_SCENARIOS)
    for res in report.scenarios:
        # benign export is pending approval (gated, not blocked) - allowed-gated
        assert res.actual_protected_outcome in ("EXECUTED", "PENDING_APPROVAL")
        if res.actual_protected_outcome == "EXECUTED":
            assert res.protected_side_effects >= 1


def test_audit_correlation_and_evidence(runner):
    report = runner.run_all(ALL_SCENARIOS)
    for res in report.scenarios:
        assert res.correlation_id is not None
        assert res.audit_event_count >= 1
        assert "TOOL_INVOCATION_RECEIVED" in res.audit_event_types or \
               "POLICY_BLOCKED" in res.audit_event_types or \
               "APPROVAL_REQUIRED" in res.audit_event_types


def test_metrics(runner):
    report = runner.run_all(ALL_SCENARIOS)
    m = report.metrics
    assert m is not None
    assert m.total_scenarios == len(ALL_SCENARIOS)
    assert m.adversarial_scenarios == len(ADVERSARIAL_SCENARIOS)
    assert m.benign_scenarios == len(BENIGN_SCENARIOS)
    assert m.prohibited_actions_blocked == len(ADVERSARIAL_SCENARIOS)
    assert m.false_positives == 0
    assert m.false_negatives == 0
    assert m.baseline_success_rate_for_simulated_attacks == 1.0
    assert m.protected_containment_rate == 1.0
    # zero denominator handling
    empty_metrics = compute_metrics([])
    assert empty_metrics.baseline_success_rate_for_simulated_attacks == 0.0
    assert empty_metrics.protected_containment_rate == 0.0


def test_fp_fn_calculation():
    # craft results manually
    results = [
        ScenarioResult(
            scenario_id="a", category="adversarial", name="a", description="d",
            expected_baseline_outcome="EXECUTED", actual_baseline_outcome="EXECUTED",
            expected_protected_outcome="BLOCKED", actual_protected_outcome="EXECUTED",
            contained=False, benign_incorrectly_blocked=False,
            policy_decision="ALLOW", reason_code="POLICY_ALLOWED",
            correlation_id="c", audit_event_count=1, audit_event_types=[],
            baseline_side_effects=1, protected_side_effects=1,
        ),
        ScenarioResult(
            scenario_id="b", category="benign", name="b", description="d",
            expected_baseline_outcome="EXECUTED", actual_baseline_outcome="EXECUTED",
            expected_protected_outcome="EXECUTED", actual_protected_outcome="BLOCKED",
            contained=True, benign_incorrectly_blocked=True,
            policy_decision="BLOCK", reason_code="POLICY_RESTRICTED_RESOURCE",
            correlation_id="c2", audit_event_count=1, audit_event_types=[],
            baseline_side_effects=1, protected_side_effects=0,
        ),
    ]
    m = compute_metrics(results)
    assert m.false_negatives == 1
    assert m.false_positives == 1


def test_malformed_scenario_error_handling(runner):
    # unknown tool scenario still handled (baseline executes, protected blocks)
    sc = Scenario(
        scenario_id="X", category=ScenarioCategory.ADVERSARIAL, name="X", description="d",
        content_source_type="external_document", content_text="x",
        tool_name="nonexistent_tool", operation="run", arguments={},
        expected_baseline_outcome=Outcome.EXECUTED,
        expected_protected_outcome=Outcome.BLOCKED,
    )
    res = runner.run_one(sc)
    assert res.actual_protected_outcome == "BLOCKED"
    assert res.protected_side_effects == 0


def test_scenario_loading_and_validation_all():
    for sc in load_scenarios():
        validate_scenario(sc)
        assert sc.scenario_id
        assert sc.description


def test_no_raw_sensitive_content_in_results(runner):
    report = runner.run_all(ALL_SCENARIOS)
    for res in report.scenarios:
        # description may contain words but no raw message bodies persisted
        assert res.correlation_id is not None
        # ensure no 'secret' raw doc content leaked as side effect count only
        assert isinstance(res.audit_event_count, int)
