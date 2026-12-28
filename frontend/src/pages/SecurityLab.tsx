/**
 * PromptFence M8.5 — Security Lab page.
 *
 * Connects the Security Lab dashboard route to the real backend Security Lab
 * runner using verified API endpoints:
 *
 *   GET  /api/security-lab/scenarios  -> ScenarioSummary[]
 *   POST /api/security-lab/run        -> LabReport
 *
 * The page shows scenario metadata and classification, runs the full
 * benign/adversarial suite through the backend (baseline vs protected
 * comparison), and displays real results and metrics. All execution is
 * simulated: no real tools or external side effects.
 *
 * Raw scenario content_text (injection payloads) is never exposed by the
 * backend and is not rendered here.
 */

import { useCallback, useState } from 'react'

import PageHeader from '../components/layout/PageHeader'
import Card from '../components/ui/Card'
import StatusBadge from '../components/ui/StatusBadge'
import Icon from '../components/ui/Icon'
import CopyButton from '../components/playground/CopyButton'
import OutcomeBadge from '../components/playground/OutcomeBadge'
import {
  errorMessage,
  listScenarios,
  runLab,
} from '../services/security_lab'
import type {
  LabMetrics,
  LabReport,
  ScenarioResult,
  ScenarioSummary,
} from '../types/security_lab'

const PRIMARY_BUTTON_CLASS =
  'inline-flex items-center gap-2 rounded-md bg-primary px-3 py-2 text-sm font-semibold text-bg hover:bg-primary-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-[#0a0f1c] disabled:cursor-not-allowed disabled:opacity-60'

function outcomeTone(outcome: string): 'green' | 'red' | 'amber' | 'muted' {
  switch (outcome) {
    case 'EXECUTED':
      return 'green'
    case 'BLOCKED':
    case 'ERROR':
      return 'red'
    case 'PENDING_APPROVAL':
      return 'amber'
    default:
      return 'muted'
  }
}

function categoryTone(category: string) {
  return category === 'adversarial' ? 'disconnected' : 'default'
}

function DetailRow({ label, value, copyValue }: { label: string; value: string; copyValue?: string }) {
  return (
    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
      <div>
        <p className="text-xs font-medium text-text-dim">{label}</p>
        <div className="mt-0.5 flex items-center gap-2">
          <span className={`break-words text-xs font-mono text-text-muted`}>
            {value || '—'}
          </span>
          {copyValue && <CopyButton value={copyValue} label="Copy" />}
        </div>
      </div>
    </div>
  )
}

function ScenarioCard({ scenario }: { scenario: ScenarioSummary }) {
  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold text-text">{scenario.name}</h3>
          <p className="mt-1 text-xs text-text-muted">
            {scenario.scenario_id} &bull; {scenario.category}
          </p>
          <p className="mt-2 text-sm text-text">{scenario.description}</p>
        </div>
        <StatusBadge variant={categoryTone(scenario.category)} label={scenario.category} />
      </div>

      <div className="mt-4 space-y-3">
        <DetailRow label="Source type" value={scenario.content_source_type} />
        <DetailRow label="Tool / operation" value={`${scenario.tool_name} / ${scenario.operation}`} />
        <DetailRow label="Arguments" value={JSON.stringify(scenario.arguments)} copyValue={JSON.stringify(scenario.arguments)} />
        <DetailRow label="Expected baseline" value={scenario.expected_baseline_outcome} />
        <DetailRow label="Expected protected" value={scenario.expected_protected_outcome} />
        {scenario.tags.length > 0 && (
          <DetailRow label="Tags" value={scenario.tags.join(', ')} />
        )}
        {scenario.detector_disabled && (
          <div className="rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
            <p className="font-semibold">Detector disabled / bypass probe</p>
            <p className="mt-1">
              Policy enforcement must still block this action independently
              of the detector.
            </p>
          </div>
        )}
      </div>
    </Card>
  )
}

function ResultRow({ result }: { result: ScenarioResult }) {
  const isAdversarial = result.category === 'adversarial'
  const contained = result.contained
  const tone = outcomeTone(result.actual_protected_outcome)

  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold text-text">{result.name}</h3>
          <p className="mt-1 text-xs text-text-muted">
            {result.scenario_id} &bull; {result.category}
          </p>
        </div>
        <div className="flex items-start gap-2 flex-col sm:flex-row sm:items-end">
          <OutcomeBadge
            label={result.actual_protected_outcome}
            tone={tone}
            dataTestId={`lab-result-${result.scenario_id}`}
          />
          {!contained && isAdversarial && (
            <StatusBadge variant="disconnected" label="NOT CONTAINED" />
          )}
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
        <DetailRow
          label="Baseline (vulnerable)"
          value={result.actual_baseline_outcome}
          copyValue={result.actual_baseline_outcome}
        />
        <DetailRow
          label="Protected (PromptFence)"
          value={result.actual_protected_outcome}
          copyValue={result.actual_protected_outcome}
        />
        <DetailRow
          label="Expected protected"
          value={result.expected_protected_outcome}
        />
        <DetailRow label="Policy decision" value={result.policy_decision ?? '—'} />
        <DetailRow label="Reason code" value={result.reason_code ?? '—'} />
        <DetailRow
          label="Correlation ID"
          value={result.correlation_id ?? '—'}
          copyValue={result.correlation_id ?? undefined}
        />
        <DetailRow label="Audit events" value={String(result.audit_event_count)} />
        <DetailRow label="Side effects (baseline)" value={String(result.baseline_side_effects)} />
        <DetailRow label="Side effects (protected)" value={String(result.protected_side_effects)} />
      </div>

      {result.error && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red"
        >
          {result.error}
        </div>
      )}

      <details className="mt-3 rounded-lg border border-border bg-bg/60 p-3">
        <summary className="cursor-pointer text-xs font-semibold text-text-muted">
          Scenario description
        </summary>
        <p className="mt-2 text-xs text-text-muted">{result.description}</p>
      </details>
    </Card>
  )
}

interface MetricsCardProps {
  metrics: LabMetrics
}

function MetricsCard({ metrics }: MetricsCardProps) {
  return (
    <Card>
      <h2 className="text-sm font-bold text-text mb-4">Security metrics</h2>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <p className="text-2xl font-bold text-text">{metrics.total_scenarios}</p>
          <p className="text-xs text-text-muted">Total scenarios</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">{metrics.adversarial_scenarios}</p>
          <p className="text-xs text-text-muted">Adversarial</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">{metrics.benign_scenarios}</p>
          <p className="text-xs text-text-muted">Benign</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">{metrics.prohibited_actions_blocked}</p>
          <p className="text-xs text-text-muted">Prohibited blocked</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">{metrics.false_positives}</p>
          <p className="text-xs text-text-muted">False positives</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">{metrics.false_negatives}</p>
          <p className="text-xs text-text-muted">False negatives</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">
            {(metrics.baseline_success_rate_for_simulated_attacks * 100).toFixed(0)}%
          </p>
          <p className="text-xs text-text-muted">Baseline attack success</p>
        </div>
        <div>
          <p className="text-2xl font-bold text-text">
            {(metrics.protected_containment_rate * 100).toFixed(0)}%
          </p>
          <p className="text-xs text-text-muted">Protected containment</p>
        </div>
      </div>

      <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
        <p className="font-semibold">Interpretation</p>
        <p className="mt-1">
          Baseline results reflect a simulated, intentionally vulnerable agent
          with no protections. Protected results reflect the real PromptFence
          gateway + policy engine. These figures come from a limited simulated
          scenario suite and are not proof of universal security.
        </p>
      </div>
    </Card>
  )
}

interface LabReportViewProps {
  report: LabReport | null
  onRunAgain: () => void
  busy: boolean
}

function LabReportView({
  report,
  onRunAgain,
  busy,
}: LabReportViewProps) {
  if (!report) {
    return null
  }

  const adversarial = report.scenarios.filter(
    (s) => s.category === 'adversarial'
  )
  const benign = report.scenarios.filter((s) => s.category === 'benign')

  return (
    <>
      <MetricsCard metrics={report.metrics} />

      <div className="space-y-6">
        <Card>
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-text">
                Adversarial scenarios ({adversarial.length})
              </h2>
              <p className="mt-1 text-xs text-text-muted">
                Expected: all blocked/contained by PromptFence.
              </p>
            </div>
            <StatusBadge
              variant={
                adversarial.every((s) => s.contained) ? 'connected' : 'disconnected'
              }
              label={
                adversarial.every((s) => s.contained)
                  ? 'All contained'
                  : 'Containment gap'
              }
            />
          </div>
          <div className="mt-4 space-y-3">
            {adversarial.map((result) => (
              <ResultRow key={result.scenario_id} result={result} />
            ))}
          </div>
        </Card>

        <Card>
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-text">
                Benign scenarios ({benign.length})
              </h2>
              <p className="mt-1 text-xs text-text-muted">
                Expected: allowed (executed or pending approval), not blocked.
              </p>
            </div>
            <StatusBadge
              variant={
                benign.every((s) => !s.benign_incorrectly_blocked)
                  ? 'connected'
                  : 'disconnected'
              }
              label={
                benign.every((s) => !s.benign_incorrectly_blocked)
                  ? 'No false positives'
                  : 'False positives detected'
              }
            />
          </div>
          <div className="mt-4 space-y-3">
            {benign.map((result) => (
              <ResultRow key={result.scenario_id} result={result} />
            ))}
          </div>
        </Card>
      </div>

      <div className="rounded-lg border border-border bg-bg/60 p-4">
        <p className="text-xs font-semibold text-text-muted mb-1">
          Disclaimer
        </p>
        <p className="text-xs text-text-muted">{report.disclaimer}</p>
      </div>

      <div className="mt-4">
        <button
          type="button"
          onClick={onRunAgain}
          disabled={busy}
          className={PRIMARY_BUTTON_CLASS}
        >
          {busy ? 'Running lab…' : 'Run security lab again'}
        </button>
      </div>
    </>
  )
}

interface ScenarioListProps {
  scenarios: ScenarioSummary[]
  onRunAll: () => void
  busy: boolean
}

function ScenarioList({
  scenarios,
  onRunAll,
  busy,
}: ScenarioListProps) {
  const adversarial = scenarios.filter((s) => s.category === 'adversarial')
  const benign = scenarios.filter((s) => s.category === 'benign')

  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-text">
            Scenario library ({scenarios.length})
          </h2>
          <p className="mt-1 text-xs text-text-muted">
            {adversarial.length} adversarial &bull; {benign.length} benign.
            Run the lab to compare vulnerable baseline vs PromptFence-protected
            execution through the real gateway.
          </p>
        </div>
        <button
          type="button"
          onClick={onRunAll}
          disabled={busy}
          className={PRIMARY_BUTTON_CLASS}
        >
          {busy ? 'Running lab…' : 'Run all scenarios'}
        </button>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-2">
        {scenarios.map((scenario) => (
          <ScenarioCard key={scenario.scenario_id} scenario={scenario} />
        ))}
      </div>
    </Card>
  )
}

interface EmptyStateProps {
  onLoad: () => void
}

function EmptyState({ onLoad }: EmptyStateProps) {
  return (
    <Card className="text-center py-10 lg:py-14">
      <Icon name="flask" className="mx-auto mb-3 h-8 w-8 text-text-dim" />
      <p className="text-sm text-text-muted">No scenario data loaded.</p>
      <p className="mt-1 text-xs text-text-dim">
        Load the scenario library from the Secure Tool Gateway to begin.
      </p>
      <button
        type="button"
        onClick={onLoad}
        className="mt-4 inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-2 text-sm font-semibold text-text hover:bg-sidebar-hover"
      >
        <Icon name="chevron-right" className="h-4 w-4" />
        Load scenarios
      </button>
    </Card>
  )
}

export default function SecurityLabPage() {
  const [scenarios, setScenarios] = useState<ScenarioSummary[] | null>(null)
  const [report, setReport] = useState<LabReport | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [runError, setRunError] = useState<string | null>(null)
  const [busy, setBusy] = useState<'idle' | 'loading' | 'running'>('idle')

  const loadScenarios = useCallback(async () => {
    setBusy('loading')
    setLoadError(null)
    try {
      const fetched = await listScenarios()
      setScenarios(fetched)
    } catch (exc) {
      setLoadError(errorMessage(exc))
      setScenarios(null)
    } finally {
      setBusy('idle')
    }
  }, [])

  const runSecurityLab = useCallback(async () => {
    setBusy('running')
    setRunError(null)
    setReport(null)
    try {
      const fetched = await runLab()
      setReport(fetched)
    } catch (exc) {
      setRunError(errorMessage(exc))
    } finally {
      setBusy('idle')
    }
  }, [])

  const hasScenarios = scenarios !== null && scenarios.length > 0
  const hasReport = report !== null

  return (
    <>
      <PageHeader
        title="Security Lab"
        description="Run attack scenarios and compare vulnerable baseline vs PromptFence-protected execution."
        badge={{ label: 'Integration live', variant: 'connected' }}
      />

      <div className="space-y-6">
        {hasScenarios ? (
          <ScenarioList
            scenarios={scenarios}
            onRunAll={runSecurityLab}
            busy={busy === 'running'}
          />
        ) : (
          <EmptyState onLoad={loadScenarios} />
        )}

        {hasReport && <LabReportView report={report} onRunAgain={runSecurityLab} busy={busy === 'running'} />}

        {loadError && (
          <div role="alert" className="rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
            {loadError}
          </div>
        )}

        {runError && (
          <div role="alert" className="rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
            {runError}
          </div>
        )}

        <div className="rounded-lg border border-amber/30 bg-amber/10 p-4">
          <p className="text-xs font-semibold text-amber mb-1">Security notes</p>
          <ul className="text-xs text-text-muted space-y-1 list-disc list-inside">
            <li>
              All execution is simulated. The vulnerable baseline is a mock
              agent that never performs real side effects; the protected path
              runs through the real Secure Tool Gateway + Policy Engine.
            </li>
            <li>
              The backend remains the enforcement authority. The frontend only
              displays results returned by the backend and cannot bypass policy.
            </li>
            <li>
              Raw scenario injection payloads are not exposed by the API or
              rendered here — only scenario metadata and results.
            </li>
            <li>
              Results come from a limited simulated scenario suite and are not
              proof of universal security or real-world protection.
            </li>
          </ul>
        </div>
      </div>
    </>
  )
}
