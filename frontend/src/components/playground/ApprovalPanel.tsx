import { useEffect, useState } from 'react'

import type {
  ApprovalRequest,
  GatewayResult,
} from '../../types/gateway'
import type { BusyAction } from '../../types/playground'
import Card from '../ui/Card'
import Icon from '../ui/Icon'
import CopyButton from './CopyButton'
import JsonBlock from './JsonBlock'
import OutcomeBadge, { approvalTone } from './OutcomeBadge'

interface ApprovalPanelProps {
  approval: ApprovalRequest | null
  approvalId: string | null
  result: GatewayResult | null
  busy: BusyAction | null
  error: string | null
  onApprove: () => void
  onReject: () => void
  onRefresh: () => void
}

function useCountdown(
  expiresAt: string | null,
  active: boolean
): number | null {
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    if (!active || !expiresAt) {
      return
    }
    setNow(Date.now())
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [active, expiresAt])

  if (!active || !expiresAt) {
    return null
  }

  return Math.max(0, Math.ceil((new Date(expiresAt).getTime() - now) / 1000))
}

function formatCountdown(seconds: number): string {
  const minutes = Math.floor(seconds / 60)
  const remainder = seconds % 60
  return `${minutes}:${remainder.toString().padStart(2, '0')}`
}

function formatTimestamp(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

function Detail({
  label,
  value,
  mono = false,
  copyValue,
}: {
  label: string
  value: string
  mono?: boolean
  copyValue?: string
}) {
  return (
    <div>
      <p className="text-xs font-medium text-text-dim">{label}</p>
      <div className="mt-0.5 flex items-center gap-2">
        <span
          className={`break-words text-xs ${
            mono ? 'font-mono text-text-muted' : 'text-text'
          }`}
        >
          {value || '—'}
        </span>
        {copyValue && <CopyButton value={copyValue} label="Copy" />}
      </div>
    </div>
  )
}

export default function ApprovalPanel({
  approval,
  approvalId,
  result,
  busy,
  error,
  onApprove,
  onReject,
  onRefresh,
}: ApprovalPanelProps) {
  const countdown = useCountdown(
    approval?.expires_at ?? null,
    approval?.status === 'PENDING'
  )

  if (approvalId !== null && approval === null) {
    return (
      <Card>
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-text">Approval workflow</h2>
            <p className="mt-1 text-xs text-text-muted">
              Approval ID {approvalId}
            </p>
          </div>
          <Icon name="clock" className="h-5 w-5 shrink-0 text-text-dim" />
        </div>
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          The approval record could not be loaded. The invocation may still be
          pending in the backend. Refresh to retrieve its current state.
        </div>
        {error && (
          <div role="alert" className="mt-3 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
            {error}
          </div>
        )}
        <button
          type="button"
          onClick={onRefresh}
          disabled={busy === 'refresh'}
          className="mt-3 inline-flex items-center rounded-md border border-border bg-surface px-3 py-2 text-xs font-semibold text-text hover:bg-sidebar-hover disabled:cursor-not-allowed disabled:opacity-60"
        >
          {busy === 'refresh' ? 'Refreshing…' : 'Refresh approval status'}
        </button>
      </Card>
    )
  }

  if (approval === null) {
    return null
  }

  const isPending = approval.status === 'PENDING'
  const isBusy = busy !== null

  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-text">Approval workflow</h2>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <OutcomeBadge
              label={approval.status}
              tone={approvalTone(approval.status)}
            />
            {isPending && countdown !== null && (
              <span className="text-xs text-text-dim">
                Expires in {formatCountdown(countdown)}
              </span>
            )}
          </div>
        </div>
        <Icon name="shield" className="h-5 w-5 shrink-0 text-text-dim" />
      </div>

      {isPending && (
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          The tool has not executed. Approving re-evaluates policy and executes
          only after the backend confirms it. Rejecting prevents execution.
        </div>
      )}

      {approval.status === 'EXECUTED' && result?.status === 'EXECUTED' && (
        <div className="mt-4 rounded-lg border border-green/30 bg-green/10 p-3 text-xs text-green">
          Approved and executed. The execution result is shown above.
        </div>
      )}

      {approval.status === 'EXECUTED' && result?.status !== 'EXECUTED' && (
        <div className="mt-4 rounded-lg border border-border bg-surface p-3 text-xs text-text-muted">
          The approval is EXECUTED, but the current view does not include an
          execution result. Refresh to reconcile.
        </div>
      )}

      {approval.status === 'REJECTED' && (
        <div className="mt-4 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
          Rejected. The tool was not executed.
        </div>
      )}

      {approval.status === 'EXPIRED' && (
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          Expired at {formatTimestamp(approval.expires_at)}. The tool was not
          executed. Submit a new invocation to try again.
        </div>
      )}

      {approval.status === 'FAILED' && (
        <div className="mt-4 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
          The execution attempt failed. This approval is terminal and cannot be
          retried.
        </div>
      )}

      {(approval.status === 'APPROVED' || approval.status === 'EXECUTING') && (
        <div className="mt-4 rounded-lg border border-border bg-surface p-3 text-xs text-text-muted">
          Approved. The backend is executing or has consumed the approval. Do not
          resubmit.
        </div>
      )}

      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Detail
          label="Approval ID"
          value={approval.approval_id}
          copyValue={approval.approval_id}
        />
        <Detail
          label="Tool / operation"
          value={`${approval.tool_name} / ${approval.operation}`}
        />
        <Detail
          label="Policy reason"
          value={approval.policy_reason_code}
          mono
        />
        <Detail label="Policy ID" value={approval.policy_id ?? '—'} mono />
        <Detail label="Created" value={formatTimestamp(approval.created_at)} />
        <Detail
          label="Expires"
          value={
            isPending && countdown !== null
              ? `${formatTimestamp(approval.expires_at)} (in ${formatCountdown(
                  countdown
                )})`
              : formatTimestamp(approval.expires_at)
          }
        />
        <Detail
          label="Correlation ID"
          value={approval.correlation_id ?? '—'}
          copyValue={approval.correlation_id ?? undefined}
        />
      </div>

      {isPending ? (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onApprove}
            disabled={isBusy}
            aria-busy={busy === 'approve'}
            data-testid="approve-button"
            className="inline-flex items-center gap-2 rounded-md bg-green px-3 py-2 text-xs font-semibold text-bg hover:bg-green/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-green focus-visible:ring-offset-2 focus-visible:ring-offset-[#0a0f1c] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {busy === 'approve' ? 'Approving…' : 'Approve and execute'}
          </button>
          <button
            type="button"
            onClick={onReject}
            disabled={isBusy}
            aria-busy={busy === 'reject'}
            data-testid="reject-button"
            className="inline-flex items-center gap-2 rounded-md border border-red/40 bg-surface px-3 py-2 text-xs font-semibold text-red hover:bg-red/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red focus-visible:ring-offset-2 focus-visible:ring-offset-[#0a0f1c] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {busy === 'reject' ? 'Rejecting…' : 'Reject'}
          </button>
          <button
            type="button"
            onClick={onRefresh}
            disabled={isBusy}
            className="inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-2 text-xs font-semibold text-text-muted hover:bg-sidebar-hover disabled:cursor-not-allowed disabled:opacity-60"
          >
            Refresh
          </button>
        </div>
      ) : (
        <div className="mt-4">
          <button
            type="button"
            onClick={onRefresh}
            disabled={busy === 'refresh'}
            className="inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-2 text-xs font-semibold text-text-muted hover:bg-sidebar-hover disabled:cursor-not-allowed disabled:opacity-60"
          >
            {busy === 'refresh' ? 'Refreshing…' : 'Refresh status'}
          </button>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red"
        >
          {error}
        </div>
      )}

      <details className="mt-4 rounded-lg border border-border bg-bg/60 p-3">
        <summary className="cursor-pointer text-xs font-semibold text-text-muted">
          Approval binding and arguments
        </summary>
        <div className="mt-3 space-y-3">
          <JsonBlock value={approval.arguments} label="Arguments approved" />
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div>
              <p className="text-xs font-medium text-text-dim">
                Action fingerprint
              </p>
              <p className="mt-0.5 break-all font-mono text-xs text-text-muted">
                {approval.action_fingerprint}
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-text-dim">
                Origin fingerprint
              </p>
              <p className="mt-0.5 break-all font-mono text-xs text-text-muted">
                {approval.origin_fingerprint}
              </p>
            </div>
          </div>
        </div>
      </details>
    </Card>
  )
}