/**
 * PromptFence M8.2 — Four KPI metric cards for the Overview dashboard.
 */

import KpiCard from './KpiCard'
import type { OverviewMetrics } from '../../types/audit'

interface MetricsSummaryProps {
  metrics: OverviewMetrics
}

export default function MetricsSummary({ metrics }: MetricsSummaryProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <KpiCard
        title="Total requests"
        value={metrics.totalRequests}
        accent="primary"
      />
      <KpiCard
        title="Allowed"
        value={metrics.allowed}
        accent="green"
      />
      <KpiCard
        title="Blocked"
        value={metrics.blocked}
        accent="red"
      />
      <KpiCard
        title="Pending approvals"
        value={metrics.pending}
        accent="amber"
      />
    </div>
  )
}
