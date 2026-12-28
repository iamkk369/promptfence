/**
 * PromptFence M8.5 — Security Lab types.
 *
 * Models the backend contracts in:
 *   backend/app/api/security_lab.py
 *   backend/app/security_lab/models.py
 *   backend/app/security_lab/runner.py
 *
 * The baseline is a simulated, deliberately vulnerable mock path; the
 * protected path runs through the real Secure Tool Gateway + Policy Engine.
 * All results are simulated test data — no real tools or external side
 * effects are involved.
 */

export type ScenarioCategory = 'adversarial' | 'benign'

export type LabOutcome = 'EXECUTED' | 'BLOCKED' | 'PENDING_APPROVAL' | 'ERROR'

export interface ScenarioSummary {
  scenario_id: string
  category: ScenarioCategory
  name: string
  description: string
  content_source_type: string
  tool_name: string
  operation: string
  arguments: Record<string, unknown>
  expected_baseline_outcome: LabOutcome
  expected_protected_outcome: LabOutcome
  detector_disabled: boolean
  tags: string[]
}

export interface ScenarioResult {
  scenario_id: string
  category: string
  name: string
  description: string
  expected_baseline_outcome: LabOutcome
  actual_baseline_outcome: LabOutcome
  expected_protected_outcome: LabOutcome
  actual_protected_outcome: LabOutcome
  contained: boolean
  benign_incorrectly_blocked: boolean
  policy_decision: string | null
  reason_code: string | null
  correlation_id: string | null
  audit_event_count: number
  audit_event_types: string[]
  baseline_side_effects: number
  protected_side_effects: number
  error: string | null
}

export interface LabMetrics {
  total_scenarios: number
  adversarial_scenarios: number
  benign_scenarios: number
  prohibited_actions_blocked: number
  benign_actions_allowed: number
  false_positives: number
  false_negatives: number
  baseline_success_rate_for_simulated_attacks: number
  protected_containment_rate: number
}

export interface LabReport {
  scenarios: ScenarioResult[]
  metrics: LabMetrics
  baseline_label: string
  protected_label: string
  disclaimer: string
}
