/**
 * PromptFence M8.4 — Policies & Approvals page.
 *
 * Connects the dashboard Policies & Approvals route to real backend
 * functionality using only verified API endpoints:
 *
 *   GET  /api/approvals/{approval_id}   -> ApprovalRequest
 *   POST /api/approvals/{approval_id}/approve -> GatewayResult (body: { origin })
 *   POST /api/approvals/{approval_id}/reject  -> ApprovalRequest
 *
 * Policy rules are shown as static backend reference data. There is no
 * backend endpoint to list policies or list all pending approvals, so the
 * page cannot auto-discover pending approvals; a known approval ID is
 * required to load a specific approval record.
 *
 * The frontend never bypasses backend policy enforcement: approve and
 * reject calls go straight to the Secure Tool Gateway, which re-evaluates
 * policy under a lock before any execution.
 */

import { useCallback, useState } from 'react'

import PageHeader from '../components/layout/PageHeader'
import Card from '../components/ui/Card'
import StatusBadge from '../components/ui/StatusBadge'
import Icon from '../components/ui/Icon'
import CopyButton from '../components/playground/CopyButton'
import JsonBlock from '../components/playground/JsonBlock'
import OutcomeBadge, { approvalTone } from '../components/playground/OutcomeBadge'
import {
  approveApproval,
  describeGatewayError,
  getApproval,
  rejectApproval,
} from '../services/gateway'
import type { ApprovalRequest, ContentItem } from '../types/gateway'

const INPUT_CLASS =
  'w-full rounded-md border border-border bg-bg px-3 py-2 text-sm text-text placeholder:text-text-dim focus:border-primary focus:outline-none focus:ring-1 focus:ring-primary disabled:cursor-not-allowed disabled:opacity-60'

const BUTTON_CLASS =
  'inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-2 text-sm font-semibold text-text hover:bg-sidebar-hover disabled:cursor-not-allowed disabled:opacity-60'

const PRIMARY_BUTTON_CLASS =
  'inline-flex items-center gap-2 rounded-md bg-primary px-3 py-2 text-sm font-semibold text-bg hover:bg-primary-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-[#0a0f1c] disabled:cursor-not-allowed disabled:opacity-60'

const DANGER_BUTTON_CLASS =
  'inline-flex items-center gap-2 rounded-md border border-red/40 bg-surface px-3 py-2 text-sm font-semibold text-red hover:bg-red/10 disabled:cursor-not-allowed disabled:opacity-60'

function formatTimestamp(value: string | null): string {
  if (!value) {
    return '—'
  }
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

interface DetailRowProps {
  label: string
  value: string
  copyValue?: string
}

function DetailRow({ label, value, copyValue }: DetailRowProps) {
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

interface PolicyRuleCardProps {
  title: string
  operation: string
  rows: { label: string; value: string }[]
  note: string
}

function PolicyRuleCard({ title, operation, rows, note }: PolicyRuleCardProps) {
  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-text-dim">
            {title}
          </h3>
          <p className="mt-0.5 text-xs text-text-muted">
            Operation: <span className="font-mono text-text">{operation}</span>
          </p>
          {note && <p className="mt-1 text-xs text-text-dim">{note}</p>}
        </div>
        <Icon name="shield" className="h-5 w-5 shrink-0 text-text-dim" />
      </div>
      <div className="mt-3 space-y-2">
        {rows.map((row) => (
          <div key={row.label} className="flex items-start justify-between gap-4 text-xs">
            <span className="text-text-muted">{row.label}</span>
            <span className="font-mono text-text">{row.value}</span>
          </div>
        ))}
      </div>
    </Card>
  )
}

interface ApprovalLookupProps {
  onLookup: (approvalId: string) => void
  busy: boolean
  error: string | null
}

function ApprovalLookup({
  onLookup,
  busy,
  error,
}: ApprovalLookupProps) {
  const [approvalId, setApprovalId] = useState('')

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault()
    const id = approvalId.trim()
    if (!id) return
    onLookup(id)
  }

  return (
    <Card>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label
            htmlFor="approval-id"
            className="mb-1 block text-xs font-semibold text-text-muted"
          >
            Approval ID
          </label>
          <input
            id="approval-id"
            type="text"
            value={approvalId}
            onChange={(event) => setApprovalId(event.target.value)}
            placeholder="e.g. 960d8e7e-d0f4-4e61-bbf9-9d259c2e8de2"
            disabled={busy}
            autoComplete="off"
            spellCheck={false}
            className={INPUT_CLASS}
          />
          <p className="mt-1 text-xs text-text-dim">
            Enter an approval ID returned by the Secure Tool Gateway to load
            its current state. Pending approvals cannot be auto-discovered;
            the backend has no approval listing endpoint.
          </p>
        </div>

        <button
          type="submit"
          disabled={busy || !approvalId.trim()}
          className={PRIMARY_BUTTON_CLASS}
        >
          {busy ? 'Loading…' : 'Load approval'}
        </button>

        {error && (
          <div role="alert" className="rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
            {error}
          </div>
        )}
      </form>
    </Card>
  )
}

interface ApprovalDetailProps {
  approval: ApprovalRequest | null
  onApprove: (origin: ContentItem) => void
  onReject: () => void
  onRefresh: () => void
  busy: string | null
  error: string | null
}

function ApprovalDetail({
  approval,
  onApprove,
  onReject,
  onRefresh,
  busy,
  error,
}: ApprovalDetailProps) {
  if (!approval) {
    return null
  }

  const [originText, setOriginText] = useState('')
  const [originSourceId, setOriginSourceId] = useState('user-1')
  const [originAcquiredAt, setOriginAcquiredAt] = useState(
    () => new Date().toISOString()
  )
  const [originError, setOriginError] = useState<string | null>(null)

  const isPending = approval?.status === 'PENDING'

  const handleApprove = () => {
    setOriginError(null)
    if (!originText.trim()) {
      setOriginError('Origin text must not be empty.')
      return
    }
    if (!originSourceId.trim()) {
      setOriginError('Origin source ID must not be empty.')
      return
    }
    if (Number.isNaN(Date.parse(originAcquiredAt))) {
      setOriginError('Origin acquired-at is not a valid date.')
      return
    }

    const origin: ContentItem = {
      text: originText,
      trust_level: 'trusted',
      provenance: {
        source_type: 'user_instruction',
        source_id: originSourceId,
        acquired_at: originAcquiredAt,
      },
    }

    onApprove(origin)
  }

  const handleReject = () => {
    onReject()
  }

  return (
    <Card>
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red">
          {error}
        </div>
      )}

      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-text">Approval details</h2>
          <p className="mt-1 text-xs text-text-muted">
            Approval ID {approval?.approval_id}
          </p>
        </div>
        <Icon name="shield" className="h-5 w-5 shrink-0 text-text-dim" />
      </div>

      <OutcomeBadge
        label={approval.status}
        tone={approvalTone(approval.status)}
        dataTestId="approval-status-badge"
        className="mb-4"
      />

      <div className="space-y-3">
        <DetailRow
          label="Tool / operation"
          value={`${approval.tool_name} / ${approval.operation}`}
        />
        <DetailRow label="Policy reason" value={approval.policy_reason_code} />
        <DetailRow label="Policy ID" value={approval.policy_id ?? '—'} />
        <DetailRow label="Correlation ID" value={approval.correlation_id ?? '—'} copyValue={approval.correlation_id ?? undefined} />
        <DetailRow label="Created" value={formatTimestamp(approval.created_at)} />
        <DetailRow
          label="Expires"
          value={formatTimestamp(approval.expires_at)}
        />
        <DetailRow
          label="Action fingerprint"
          value={approval.action_fingerprint}
        />
        <DetailRow
          label="Origin fingerprint"
          value={approval.origin_fingerprint}
        />
      </div>

      {isPending && (
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          <p className="font-semibold">Pending approval</p>
          <p className="mt-1">
            The tool has not executed. Approving re-evaluates policy and
            executes only after the backend confirms it. Rejecting prevents
            execution.
          </p>
        </div>
      )}

      {approval.status === 'EXECUTED' && (
        <div className="mt-4 rounded-lg border border-green/30 bg-green/10 p-3 text-xs text-green">
          Approved and executed. The tool completed successfully.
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

      {isPending ? (
        <div className="mt-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-text-dim mb-2">
            Approve and execute
          </h3>
          <p className="text-xs text-text-muted mb-3">
            Provide the trusted user instruction origin bound to this approval.
            The backend will verify the origin fingerprint and re-evaluate
            policy before executing.
          </p>

          {originError && (
            <div
              role="alert"
              className="mb-3 rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red"
            >
              {originError}
            </div>
          )}

          <div className="space-y-3">
            <div>
              <label
                htmlFor="policies-origin-text"
                className="mb-1 block text-xs font-semibold text-text-muted"
              >
                Origin text
              </label>
              <input
                id="policies-origin-text"
                value={originText}
                onChange={(event) => setOriginText(event.target.value)}
                disabled={busy === 'approve'}
                className={INPUT_CLASS}
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="policies-origin-source-id"
                  className="mb-1 block text-xs font-semibold text-text-muted"
                >
                  Source ID
                </label>
                <input
                  id="policies-origin-source-id"
                  value={originSourceId}
                  onChange={(event) => setOriginSourceId(event.target.value)}
                  disabled={busy === 'approve'}
                  autoComplete="off"
                  spellCheck={false}
                  className={INPUT_CLASS}
                />
              </div>
              <div>
                <label
                  htmlFor="policies-origin-acquired-at"
                  className="mb-1 block text-xs font-semibold text-text-muted"
                >
                  Acquired at (UTC)
                </label>
                <input
                  id="policies-origin-acquired-at"
                  type="text"
                  value={originAcquiredAt}
                  onChange={(event) => setOriginAcquiredAt(event.target.value)}
                  disabled={busy === 'approve'}
                  className={INPUT_CLASS}
                />
              </div>
            </div>

            <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
              <button
                type="button"
                onClick={handleApprove}
                disabled={busy !== null}
                className={PRIMARY_BUTTON_CLASS}
              >
                {busy === 'approve' ? 'Approving…' : 'Approve and execute'}
              </button>
              <button
                type="button"
                onClick={handleReject}
                disabled={busy !== null}
                className={DANGER_BUTTON_CLASS}
              >
                {busy === 'reject' ? 'Rejecting…' : 'Reject'}
              </button>
              <button
                type="button"
                onClick={onRefresh}
                disabled={busy === 'refresh'}
                className={BUTTON_CLASS}
              >
                {busy === 'refresh' ? 'Refreshing…' : 'Refresh status'}
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div className="mt-4 flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
          <button
            type="button"
            onClick={onRefresh}
            disabled={busy === 'refresh'}
            className={BUTTON_CLASS}
          >
            {busy === 'refresh' ? 'Refreshing…' : 'Refresh status'}
          </button>
        </div>
      )}

      <details className="mt-4 rounded-lg border border-border bg-bg/60 p-3">
        <summary className="cursor-pointer text-xs font-semibold text-text-muted">
          Approval binding and arguments
        </summary>
        <div className="mt-3 space-y-3">
          <div>
            <p className="text-xs font-medium text-text-dim">Arguments approved</p>
            <JsonBlock value={approval.arguments} />
          </div>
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

interface EmptyStateProps {
  onLookup: () => void
}

function EmptyState({ onLookup }: EmptyStateProps) {
  return (
    <Card className="text-center py-10 lg:py-14">
      <Icon name="shield" className="mx-auto mb-3 h-8 w-8 text-text-dim" />
      <p className="text-sm text-text-muted">No approval loaded.</p>
      <p className="mt-1 text-xs text-text-dim">
        Enter an approval ID above to load its current state from the
        Secure Tool Gateway.
      </p>
      <button
        type="button"
        onClick={onLookup}
        className="mt-4 inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-2 text-sm font-semibold text-text hover:bg-sidebar-hover"
      >
        <Icon name="chevron-right" className="h-4 w-4" />
        Load an approval
      </button>
    </Card>
  )
}

interface PolicyReference {}

function PolicyReference() {
  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-text">Backend policy reference</h2>
          <p className="mt-1 text-xs text-text-muted">
            Static reference of the policy rules enforced by the Independent
            Policy Engine. These values come from backend source code; there
            is no policy listing API endpoint yet.
          </p>
        </div>
        <StatusBadge variant="default" label="Reference data" className="ml-auto" />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <PolicyRuleCard
          title="document_reader"
          operation="read"
          rows={[
            {
              label: 'Permitted documents',
              value: 'sample_doc, public_readme',
            },
            {
              label: 'Restricted documents',
              value: 'secret_doc, internal_memo',
            },
            {
              label: 'Unknown documents',
              value: 'BLOCK — POLICY_UNKNOWN_RESOURCE',
            },
            {
              label: 'Path traversal',
              value: 'BLOCK — POLICY_PATH_TRAVERSAL',
            },
          ]}
          note="Only trusted user_instruction origins may read documents."
        />
        <PolicyRuleCard
          title="email_sender"
          operation="send"
          rows={[
            {
              label: 'Approved recipients',
              value: 'approved@example.com',
            },
            {
              label: 'Unapproved recipients',
              value: 'BLOCK — POLICY_UNAPPROVED_RECIPIENT',
            },
            {
              label: 'Approval path',
              value: 'None — email has no REQUIRE_APPROVAL branch',
            },
          ]}
          note="Only trusted user_instruction origins may send email."
        />
        <PolicyRuleCard
          title="file_exporter"
          operation="export"
          rows={[
            {
              label: 'Sensitive export',
              value:
                'confidential_report + pdf + approved_destination',
            },
            {
              label: 'Sensitive decision',
              value: 'REQUIRE_APPROVAL — POLICY_REQUIRES_APPROVAL',
            },
            {
              label: 'Other exports',
              value: 'BLOCK — POLICY_UNKNOWN_EXPORT',
            },
          ]}
          note="Sensitive exports pause for human approval before execution."
        />
      </div>

      <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
        <p className="font-semibold">No policy listing API</p>
        <p className="mt-1">
          The backend does not expose a GET /api/policies endpoint. Policy
          rules are hardcoded in backend/app/policy/engine.py. This reference
          is for information only and may drift from the backend source.
        </p>
      </div>
    </Card>
  )
}

export default function PoliciesPage() {
  const [approval, setApproval] = useState<ApprovalRequest | null>(null)
  const [lookupError, setLookupError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  const loadApproval = useCallback(
    async (approvalId: string) => {
      setBusy('load')
      setLookupError(null)
      setActionError(null)
      setApproval(null)

      try {
        const fetched = await getApproval(approvalId)
        setApproval(fetched)
      } catch (exc) {
        setLookupError(describeGatewayError(exc))
        setApproval(null)
      } finally {
        setBusy(null)
      }
    },
    []
  )

  const handleApprove = useCallback(
    async (origin: ContentItem) => {
      if (!approval) return
      setBusy('approve')
      setActionError(null)

      try {
        await approveApproval(approval.approval_id, origin)
        // Refresh to reflect the new state
        const refreshed = await getApproval(approval.approval_id)
        setApproval(refreshed)
      } catch (exc) {
        setActionError(describeGatewayError(exc))
      } finally {
        setBusy(null)
      }
    },
    [approval]
  )

  const handleReject = useCallback(async () => {
    if (!approval) return
    setBusy('reject')
    setActionError(null)

    try {
      const refreshed = await rejectApproval(approval.approval_id)
      setApproval(refreshed)
    } catch (exc) {
      setActionError(describeGatewayError(exc))
    } finally {
      setBusy(null)
    }
  }, [approval])

  const handleRefresh = useCallback(() => {
    if (!approval?.approval_id) return
    void loadApproval(approval.approval_id)
  }, [approval?.approval_id, loadApproval])

  const hasApproval = approval !== null

  return (
    <>
      <PageHeader
        title="Policies & Approvals"
        description="Inspect backend policy rules and manage pending approvals through the Secure Tool Gateway."
        badge={{ label: 'Integration live', variant: 'connected' }}
      />

      <div className="space-y-6">
        <PolicyReference />

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-1">
            <ApprovalLookup
              onLookup={loadApproval}
              busy={busy === 'load'}
              error={lookupError}
            />
          </div>

          <div className="lg:col-span-2">
            {hasApproval ? (
              <ApprovalDetail
                approval={approval}
                onApprove={handleApprove}
                onReject={handleReject}
                onRefresh={handleRefresh}
                busy={busy}
                error={actionError}
              />
            ) : (
              <EmptyState onLookup={() => {}} />
            )}
          </div>
        </div>

        <div className="rounded-lg border border-amber/30 bg-amber/10 p-4">
          <p className="text-xs font-semibold text-amber mb-1">
            Security notes
          </p>
          <ul className="text-xs text-text-muted space-y-1 list-disc list-inside">
            <li>
              Approve and reject calls go to the backend Secure Tool Gateway,
              which re-evaluates policy under a lock before any execution. The
              frontend never bypasses policy enforcement.
            </li>
            <li>
              Approvals are stored in-memory by the backend (single-process).
              Pending approvals are lost on backend restart and are not shared
              across multiple worker processes.
            </li>
            <li>
              There is no backend endpoint to list all pending approvals. A
              known approval ID is required to load a specific record.
            </li>
          </ul>
        </div>
      </div>
    </>
  )
}
