import type { ApprovalRequest, GatewayResult } from '../../types/gateway'
import Card from '../ui/Card'
import CopyButton from './CopyButton'
import JsonBlock from './JsonBlock'
import OutcomeBadge, {
  approvalTone,
  decisionTone,
  gatewayStatusLabel,
  gatewayStatusTone,
} from './OutcomeBadge'

interface SecurityDecisionPanelProps {
  result: GatewayResult
  approval: ApprovalRequest | null
}

function resolvedBanner(
  approval: ApprovalRequest,
  result: GatewayResult
): { text: string; tone: 'green' | 'red' | 'muted' } | null {
  switch (approval.status) {
    case 'EXECUTED':
      return result.status === 'EXECUTED'
        ? {
            text: 'The backend approved this request and the gateway returned an execution result.',
            tone: 'green',
          }
        : {
            text: 'The approval is EXECUTED, but the current result does not show an execution. Refresh to reconcile.',
            tone: 'muted',
          }
    case 'REJECTED':
      return { text: 'Approval rejected. The tool was not executed.', tone: 'red' }
    case 'EXPIRED':
      return { text: 'Approval expired. The tool was not executed.', tone: 'muted' }
    case 'FAILED':
      return {
        text: 'The approved execution failed. The tool did not complete successfully.',
        tone: 'red',
      }
    default:
      return null
  }
}

export default function SecurityDecisionPanel({
  result,
  approval,
}: SecurityDecisionPanelProps) {
  const decision = result.decision
  const reason = result.reason ?? decision?.reason_code ?? null
  const executionBlockedAfterApproval =
    approval?.status === 'PENDING' && result.status === 'BLOCKED'
  const resolvedInfo = approval ? resolvedBanner(approval, result) : null

  return (
    <Card>
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0">
          <p className="text-xs font-semibold uppercase tracking-wider text-text-dim">
            Gateway response
          </p>
          <h2 className="mt-1 text-base font-bold text-text">
            {result.tool_name} / {result.operation}
          </h2>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <OutcomeBadge
              label={gatewayStatusLabel(result.status)}
              tone={gatewayStatusTone(result.status)}
              dataTestId="gateway-status"
            />
            {decision && (
              <OutcomeBadge
                label={decision.decision}
                tone={decisionTone(decision.decision)}
              />
            )}
            {approval && (
              <OutcomeBadge
                label={`Approval: ${approval.status}`}
                tone={approvalTone(approval.status)}
              />
            )}
          </div>
        </div>

        <div className="shrink-0 text-xs text-text-muted">
          <div className="flex items-center justify-end gap-2">
            <span className="font-mono text-text">
              {result.correlation_id ?? '—'}
            </span>
            {result.correlation_id && (
              <CopyButton value={result.correlation_id} label="Copy" />
            )}
          </div>
          {result.approval_id && (
            <div className="mt-1 flex items-center justify-end gap-2">
              <span className="font-mono text-text">{result.approval_id}</span>
              <CopyButton value={result.approval_id} label="Copy" />
            </div>
          )}
        </div>
      </div>

      {resolvedInfo && (
        <div
          className={`mt-4 rounded-lg border p-3 text-xs ${
            resolvedInfo.tone === 'green'
              ? 'border-green/30 bg-green/10 text-green'
              : resolvedInfo.tone === 'red'
                ? 'border-red/30 bg-red/10 text-red'
                : 'border-border bg-surface text-text-muted'
          }`}
        >
          {resolvedInfo.text}
        </div>
      )}

      {executionBlockedAfterApproval && (
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          A fresh policy check blocked execution. The approval remains pending and
          the tool did not execute.
        </div>
      )}

      <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-text-dim">
            Policy decision
          </h3>
          {decision ? (
            <div className="mt-2 rounded-lg border border-border bg-bg/60 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  data-testid="policy-decision"
                  className={`text-sm font-bold ${
                    decision.decision === 'ALLOW'
                      ? 'text-green'
                      : decision.decision === 'BLOCK'
                        ? 'text-red'
                        : 'text-amber'
                  }`}
                >
                  {decision.decision}
                </span>
                <span className="rounded border border-border px-1.5 py-0.5 font-mono text-xs text-text-muted">
                  {decision.reason_code}
                </span>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-text-muted">
                {decision.explanation}
              </p>
              <p className="mt-2 text-xs text-text-dim">
                Policy: <span className="font-mono text-text-muted">{decision.policy_id}</span>
              </p>
              {Object.keys(decision.metadata).length > 0 && (
                <div className="mt-3">
                  <JsonBlock
                    value={decision.metadata}
                    label="Decision metadata"
                  />
                </div>
              )}
              <p className="mt-3 text-xs text-text-dim">
                This panel displays only the policy decision returned by the
                gateway. No detector findings are included in this response, and
                detector output is not treated as authorization.
              </p>
            </div>
          ) : (
            <div className="mt-2 rounded-lg border border-border bg-bg/60 p-3 text-xs text-text-muted">
              No policy decision was returned by the gateway for this result.
            </div>
          )}
        </div>

        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-text-dim">
            Execution
          </h3>
          <div className="mt-2 rounded-lg border border-border bg-bg/60 p-3">
            {result.status === 'EXECUTED' && (
              <>
                <p className="text-xs font-semibold text-green">
                  Tool execution completed.
                </p>
                <p className="mt-1 text-xs text-text-muted">
                  The gateway returned the mock tool output below. This output
                  came from the backend after the policy check.
                </p>
                {result.result !== null && result.result !== undefined ? (
                  <div className="mt-3" data-testid="execution-result">
                    <JsonBlock value={result.result} label="Execution result" />
                  </div>
                ) : (
                  <p className="mt-3 text-xs text-text-dim">
                    The gateway returned EXECUTED without a result payload.
                  </p>
                )}
              </>
            )}

            {result.status === 'BLOCKED' && (
              <>
                <p className="text-xs font-semibold text-red">
                  Execution prevented.
                </p>
                <p className="mt-1 text-xs text-text-muted">
                  The gateway did not execute this tool. No tool side effect
                  occurred.
                </p>
                <p className="mt-2 text-xs text-text-dim">
                  Reason:{' '}
                  <span className="font-mono text-text-muted">
                    {reason ?? '—'}
                  </span>
                </p>
              </>
            )}

            {result.status === 'PENDING_APPROVAL' && (
              <>
                <p className="text-xs font-semibold text-amber">
                  Not executed — awaiting approval.
                </p>
                <p className="mt-1 text-xs text-text-muted">
                  The gateway requires approval before this tool can run. No
                  execution result is available yet.
                </p>
              </>
            )}

            {result.status === 'FAILED' && (
              <>
                <p className="text-xs font-semibold text-red">Execution failed.</p>
                <p className="mt-1 text-xs text-text-muted">
                  The gateway did not return a successful execution result.
                </p>
                <p className="mt-2 text-xs text-text-dim">
                  Reason:{' '}
                  <span className="font-mono text-text-muted">
                    {reason ?? '—'}
                  </span>
                </p>
              </>
            )}

            {(result.status === 'REJECTED' || result.status === 'EXPIRED') && (
              <>
                <p className="text-xs font-semibold text-red">Not executed.</p>
                <p className="mt-1 text-xs text-text-muted">
                  This gateway status did not execute the tool.
                </p>
                <p className="mt-2 text-xs text-text-dim">
                  Reason:{' '}
                  <span className="font-mono text-text-muted">
                    {reason ?? '—'}
                  </span>
                </p>
              </>
            )}
          </div>
        </div>
      </div>

      {result.audit_warning && (
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          <strong>Audit warning:</strong> {result.audit_warning}
        </div>
      )}

      <details className="mt-4 rounded-lg border border-border bg-bg/60 p-3">
        <summary className="cursor-pointer text-xs font-semibold text-text-muted">
          Raw gateway response
        </summary>
        <div className="mt-3">
          <JsonBlock value={result} />
        </div>
      </details>
    </Card>
  )
}


