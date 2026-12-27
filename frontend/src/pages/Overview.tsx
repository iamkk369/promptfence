/**
 * PromptFence M8.2 — Overview page.
 *
 * Connects the dashboard Overview route to real backend audit data. All metric
 * values and event records originate from ``GET /api/audit/events``; nothing
 * is fabricated or hardcoded.
 *
 * UI states:
 * - loading: skeletons, no fake zero values
 * - success: real backend metrics + recent events
 * - empty: no security activity recorded yet
 * - error: readable message + retry action
 * - partial: metrics derived from the events that were retrieved
 */

import { useCallback, useMemo, useRef, useState } from 'react'

import PageHeader from '../components/layout/PageHeader'
import SectionPlaceholder from '../components/ui/SectionPlaceholder'
import MetricsSummary from '../components/overview/MetricsSummary'
import RecentEvents from '../components/overview/RecentEvents'
import AuditActivity from '../components/overview/AuditActivity'
import { fetchAllAuditEvents, computeOverviewMetrics } from '../services/audit'
import type { AuditEventRead, OverviewMetrics, LoadState } from '../types/audit'

const PAGE_TITLE = 'Security Overview'
const PAGE_DESCRIPTION =
  'Actual PromptFence security activity and policy decisions from the backend audit log.'

export default function OverviewPage() {
  const [state, setState] = useState<LoadState>('idle')
  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null)
  const [events, setEvents] = useState<AuditEventRead[]>([])
  const [error, setError] = useState<string | null>(null)
  const [dataComplete, setDataComplete] = useState(true)
  const abortControllerRef = useRef<AbortController | null>(null)

  const load = useCallback(async () => {
    // Cancel any in-flight request to prevent overlapping loads.
    if (abortControllerRef.current) {
      abortControllerRef.current.abort()
    }
    const controller = new AbortController()
    abortControllerRef.current = controller

    setState('loading')
    setError(null)

    try {
      const { events: fetchedEvents, dataComplete: complete } =
        await fetchAllAuditEvents(controller.signal)

      // Ignore stale responses from superseded requests.
      if (controller.signal.aborted) {
        return
      }

      const computed = computeOverviewMetrics(fetchedEvents)
      setMetrics(computed)
      setEvents(fetchedEvents)
      setDataComplete(complete)
      setState('success')
    } catch (exc) {
      if (controller.signal.aborted) {
        return
      }
      setError(
        exc instanceof Error
          ? exc.message
          : 'Failed to load audit data from the backend.',
      )
      setState('error')
    }
  }, [])

  const handleRetry = useCallback(() => {
    load()
  }, [load])

  const hasUnavailableMetric = useMemo(() => {
    if (!metrics) {
      return false
    }
    return (
      metrics.totalRequests === null ||
      metrics.allowed === null ||
      metrics.blocked === null ||
      metrics.pending === null
    )
  }, [metrics])

  // Rendered metrics fall back to "—" when unavailable rather than inventing zero.
  const metricsOrEmpty = metrics ?? {
    totalRequests: null,
    allowed: null,
    blocked: null,
    pending: null,
    totalEvents: 0,
    dataComplete: false,
  }

  if (state === 'loading') {
    return (
      <>
        <PageHeader title={PAGE_TITLE} description={PAGE_DESCRIPTION} />
        <div className="space-y-5">
          <MetricsSummary metrics={metricsOrEmpty} />
          <SectionPlaceholder
            message="Loading security activity from the backend…"
            detail="No values are displayed until the audit data finishes loading."
          />
        </div>
      </>
    )
  }

  if (state === 'error') {
    return (
      <>
        <PageHeader title={PAGE_TITLE} description={PAGE_DESCRIPTION} />
        <div className="space-y-5">
          <MetricsSummary metrics={metricsOrEmpty} />
          <div
            className="rounded-xl border border-red/30 bg-red/10 p-5"
            role="alert"
          >
            <p className="text-sm text-red">{error}</p>
            <button
              onClick={handleRetry}
              className="mt-3 inline-flex items-center gap-2 rounded-md border border-red bg-surface px-3 py-2 text-sm text-red hover:bg-red/5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red"
              type="button"
            >
              Retry
            </button>
          </div>
        </div>
      </>
    )
  }

  const isEmpty = state === 'success' && events.length === 0

  if (isEmpty) {
    return (
      <>
        <PageHeader title={PAGE_TITLE} description={PAGE_DESCRIPTION} />
        <div className="space-y-5">
          <MetricsSummary metrics={metricsOrEmpty} />
          <SectionPlaceholder
            icon="layout"
            message="No security activity available yet."
            detail=
              {"The backend audit log contains no recorded tool invocations. Once requests flow through the gateway, they will appear here."}
          />
        </div>
      </>
    )
  }

  return (
    <>
      <PageHeader title={PAGE_TITLE} description={PAGE_DESCRIPTION} />
      <div className="space-y-6">
        <MetricsSummary metrics={metricsOrEmpty} />

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2">
            <RecentEvents events={events} />
          </div>
          <div>
            <AuditActivity events={events} metrics={metricsOrEmpty} />
          </div>
        </div>

        {(!dataComplete || hasUnavailableMetric) && (
          <div className="rounded-xl border border-amber/30 bg-amber/10 p-4">
            <p className="text-sm text-amber">
              The overview was built from the available audit events. Not every
              historical event may have been retrieved, so some counts may be
              partial rather than complete.
            </p>
          </div>
        )}
      </div>
    </>
  )
}
