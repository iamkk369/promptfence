import type { AuditEventListResponse } from '../../types/audit'
import Card from '../ui/Card'
import Icon from '../ui/Icon'
import CopyButton from './CopyButton'
import {
  eventTypeLabel,
  formatEventTimestamp,
  shortenId,
} from '../../services/audit'

interface AuditPanelProps {
  correlationId: string | null
  audit: AuditEventListResponse | null
  loading: boolean
  error: string | null
  onRefresh: () => void
}

export default function AuditPanel({
  correlationId,
  audit,
  loading,
  error,
  onRefresh,
}: AuditPanelProps) {
  const events = audit?.items ?? []
  const invocationIds = Array.from(
    new Set(events.map((event) => event.invocation_id))
  ).filter((id): id is string => id.length > 0)
  const approvalIds = Array.from(
    new Set(
      events
        .map((event) => event.approval_id)
        .filter((id): id is string => Boolean(id))
    )
  )

  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-text">Request &amp; audit reference</h2>
          <p className="mt-1 text-xs text-text-muted">
            Correlation and invocation identifiers from the gateway response and
            the read-only audit API.
          </p>
        </div>
        <Icon name="terminal" className="h-5 w-5 shrink-0 text-text-dim" />
      </div>

      {!correlationId && (
        <p className="mt-4 text-xs text-text-muted">
          Submit an invocation to see its correlation ID and audit records.
        </p>
      )}

      {correlationId && loading && audit === null && (
        <p className="mt-4 text-xs text-text-muted">
          Loading audit events for this correlation…
        </p>
      )}

      {correlationId && error && (
        <div className="mt-4 rounded-lg border border-amber/30 bg-amber/10 p-3 text-xs text-amber">
          <p className="font-semibold">Audit details unavailable</p>
          <p className="mt-1">{error}</p>
          <p className="mt-1">
            The gateway response above remains authoritative. Refresh to retry
            the read-only audit lookup.
          </p>
          <button
            type="button"
            onClick={onRefresh}
            className="mt-2 rounded-md border border-amber/40 bg-surface px-2.5 py-1.5 text-xs font-semibold text-amber hover:bg-amber/5"
          >
            Refresh audit
          </button>
        </div>
      )}

      {correlationId && audit && (
        <>
          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <p className="text-xs font-medium text-text-dim">Correlation ID</p>
              <div className="mt-0.5 flex items-center gap-2">
                <span className="break-all font-mono text-xs text-text">
                  {correlationId}
                </span>
                <CopyButton value={correlationId} label="Copy" />
              </div>
            </div>
            <div>
              <p className="text-xs font-medium text-text-dim">
                Invocation ID(s) from audit
              </p>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {invocationIds.length === 0 && (
                  <span className="text-xs text-text-muted">—</span>
                )}
                {invocationIds.slice(0, 4).map((id) => (
                  <span
                    key={id}
                    className="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 font-mono text-[11px] text-text-muted"
                  >
                    {shortenId(id, 12)}
                    <button
                      type="button"
                      onClick={() => navigator.clipboard.writeText(id)}
                      title="Copy invocation ID"
                      aria-label={`Copy invocation ID ${id}`}
                      className="text-text-dim hover:text-text"
                    >
                      <Icon name="copy" className="h-3 w-3" />
                    </button>
                  </span>
                ))}
                {invocationIds.length > 4 && (
                  <span className="text-xs text-text-dim">
                    +{invocationIds.length - 4} more
                  </span>
                )}
              </div>
              <p className="mt-1 text-xs text-text-dim">
                The invoke response does not include an invocation ID. These
                values come from the audit events for this correlation.
              </p>
            </div>
            {approvalIds.length > 0 && (
              <div>
                <p className="text-xs font-medium text-text-dim">
                  Approval ID(s) from audit
                </p>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {approvalIds.slice(0, 4).map((id) => (
                    <span
                      key={id}
                      className="rounded border border-border px-1.5 py-0.5 font-mono text-[11px] text-text-muted"
                    >
                      {shortenId(id, 12)}
                    </span>
                  ))}
                  {approvalIds.length > 4 && (
                    <span className="text-xs text-text-dim">
                      +{approvalIds.length - 4} more
                    </span>
                  )}
                </div>
              </div>
            )}
            <div>
              <p className="text-xs font-medium text-text-dim">Audit page</p>
              <p className="mt-0.5 text-xs text-text-muted">
                {audit.total} total event{audit.total === 1 ? '' : 's'} returned
                in this page (limit {audit.limit}).
              </p>
            </div>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[640px] border-collapse text-xs">
              <thead>
                <tr className="border-b border-border text-left text-text-dim">
                  <th className="pb-2 pr-3 font-semibold">Time</th>
                  <th className="pb-2 pr-3 font-semibold">Event</th>
                  <th className="pb-2 pr-3 font-semibold">Tool</th>
                  <th className="pb-2 pr-3 font-semibold">Outcome</th>
                  <th className="pb-2 pr-3 font-semibold">Approval</th>
                  <th className="pb-2 font-semibold">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {events.slice(0, 10).map((event) => (
                  <tr key={event.event_id}>
                    <td className="py-2 pr-3 text-text-dim">
                      {formatEventTimestamp(event.timestamp)}
                    </td>
                    <td className="py-2 pr-3 text-text">
                      {eventTypeLabel(event.event_type)}
                    </td>
                    <td className="py-2 pr-3 text-text-muted">
                      {event.tool_name ?? '—'}
                    </td>
                    <td className="py-2 pr-3 text-text-muted">
                      {event.execution_outcome ?? '—'}
                    </td>
                    <td className="py-2 pr-3 text-text-muted">
                      {event.approval_state ?? '—'}
                    </td>
                    <td className="py-2 font-mono text-text-dim">
                      {event.policy_reason_code ?? '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {events.length === 0 && (
            <p className="mt-3 text-xs text-text-muted">
              No audit events were returned for this correlation.
            </p>
          )}

          <div className="mt-3 flex items-center justify-between gap-3">
            <p className="text-xs text-text-dim">
              Audit event IDs are available from the read-only audit API.
            </p>
            <button
              type="button"
              onClick={onRefresh}
              className="rounded-md border border-border bg-surface px-2.5 py-1.5 text-xs font-semibold text-text-muted hover:bg-sidebar-hover"
            >
              Refresh audit
            </button>
          </div>
        </>
      )}

      {correlationId && !audit && !loading && !error && (
        <p className="mt-4 text-xs text-text-muted">
          No audit data loaded. Refresh to retry the read-only audit lookup.
        </p>
      )}
    </Card>
  )
}