/**
 * PromptFence M8.2 — Recent security events list.
 *
 * Renders actual backend audit events as a responsive list. Empty and error
 * states are handled by the parent page; this component receives only the
 * events to display.
 */

import type { AuditEventRead } from '../../types/audit'
import {
  decisionColor,
  eventTypeLabel,
  formatEventTimestamp,
  shortenId,
} from '../../services/audit'

interface RecentEventsProps {
  events: AuditEventRead[]
}

export default function RecentEvents({ events }: RecentEventsProps) {
  // Show the most recent events first (backend returns oldest-first).
  const recent = [...events]
    .sort(
      (a, b) =>
        new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
    )
    .slice(0, 10)

  return (
    <div className="rounded-xl border border-border bg-surface p-5">
      <h2 className="text-sm font-bold text-text mb-4">Recent security events</h2>

      <div className="overflow-x-auto">
        <table className="w-full text-sm border-collapse">
          <thead>
            <tr className="border-b border-border text-left">
              <th className="pb-2 text-xs font-semibold text-text-muted w-24">
                Time
              </th>
              <th className="pb-2 text-xs font-semibold text-text-muted">
                Event
              </th>
              <th className="pb-2 text-xs font-semibold text-text-muted w-32">
                Tool
              </th>
              <th className="pb-2 text-xs font-semibold text-text-muted w-24">
                Decision
              </th>
              <th className="pb-2 text-xs font-semibold text-text-muted w-32">
                Reason code
              </th>
              <th className="pb-2 text-xs font-semibold text-text-muted w-24">
                Outcome
              </th>
              <th className="pb-2 text-xs font-semibold text-text-muted">
                Correlation ID
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {recent.map((event) => (
              <tr key={event.event_id} className="group">
                <td className="py-3 text-text-muted">
                  {formatEventTimestamp(event.timestamp)}
                </td>
                <td className="py-3 text-text">
                  <span className="font-medium">{eventTypeLabel(event.event_type)}</span>
                </td>
                <td className="py-3 text-text-muted">
                  {event.tool_name ?? '—'}
                </td>
                <td className="py-3">
                  <span
                    className={`font-semibold ${decisionColor(event.policy_decision)}`}
                  >
                    {event.policy_decision ?? '—'}
                  </span>
                </td>
                <td className="py-3 text-text-muted">
                  {event.policy_reason_code ?? '—'}
                </td>
                <td className="py-3 text-text-muted">
                  {event.execution_outcome ?? '—'}
                </td>
                <td className="py-3 text-text-muted font-mono text-xs">
                  {shortenId(event.correlation_id)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {recent.length === 0 && (
        <p className="mt-4 text-xs text-text-muted">
          No security events recorded yet.
        </p>
      )}
    </div>
  )
}
