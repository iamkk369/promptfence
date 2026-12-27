/**
 * PromptFence M8.2 — Audit activity summary.
 *
 * Compact allowed vs blocked distribution computed from real audit events. No
 * chart library is used; the visualization is a simple CSS-proportional bar.
 */

import type { AuditEventRead } from '../../types/audit'
import type { OverviewMetrics } from '../../types/audit'

interface AuditActivityProps {
  events: AuditEventRead[]
  metrics: OverviewMetrics
}

export default function AuditActivity({
  events,
  metrics,
}: AuditActivityProps) {
  const { allowed, blocked } = metrics
  const decisionEvents = events.filter((e) =>
    e.event_type === 'POLICY_ALLOWED' || e.event_type === 'POLICY_BLOCKED',
  )
  const totalDecisionEvents = decisionEvents.length

  const allowPercent =
    totalDecisionEvents === 0 ? 0 : Math.round((Number(allowed ?? 0) / totalDecisionEvents) * 100)
  const blockPercent =
    totalDecisionEvents === 0 ? 0 : Math.round((Number(blocked ?? 0) / totalDecisionEvents) * 100)

  return (
    <div className="rounded-xl border border-border bg-surface p-5">
      <h2 className="text-sm font-bold text-text mb-4">Audit activity</h2>

      <div className="space-y-3">
        <div className="flex items-center justify-between gap-3">
          <span className="text-sm text-text-muted">Allowed</span>
          <span className="text-sm font-semibold text-green">
            {allowed === null ? '—' : allowed}
          </span>
        </div>
        <div className="flex items-center justify-between gap-3">
          <span className="text-sm text-text-muted">Blocked</span>
          <span className="text-sm font-semibold text-red">
            {blocked === null ? '—' : blocked}
          </span>
        </div>

        <div className="mt-4">
          <div className="flex justify-between text-xs text-text-muted mb-1.5">
            <span>Allowed</span>
            <span>Blocked</span>
          </div>
          <div className="w-full h-2 rounded-full border border-border bg-border overflow-hidden">
            <div
              className={`h-full bg-green ${blockPercent === 0 && allowPercent === 0 ? 'opacity-50' : ''}`}
              style={{ width: `${allowPercent}%` }}
              role="progressbar"
              aria-valuenow={allowPercent}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label={`Allowed decisions: ${allowPercent}%`}
            />
            <div
              className="h-full bg-red"
              style={{ width: `${blockPercent}%` }}
              role="progressbar"
              aria-valuenow={blockPercent}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label={`Blocked decisions: ${blockPercent}%`}
            />
          </div>
          {totalDecisionEvents === 0 && (
            <p className="mt-2 text-xs text-text-muted">
              No policy decisions recorded yet.
            </p>
          )}
        </div>
      </div>
    </div>
  )
}
