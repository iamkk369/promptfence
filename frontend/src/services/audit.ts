/**
 * PromptFence M8.2 — Overview audit service.
 *
 * Reads from the existing read-only backend audit API
 * (``GET /api/audit/events``). The backend exposes no aggregate/metrics
 * endpoint, so metrics are derived client-side from the full event set.
 * Events are fetched page-by-page (max page size 200, the API limit) so that
 * invocation-level aggregation is accurate and not truncated by pagination.
 *
 * No backend credentials or secrets are embedded here. The base URL is reused
 * from the existing frontend configuration (``VITE_API_BASE_URL``).
 */

import type {
  AuditEventListResponse,
  AuditEventRead,
  OverviewMetrics,
} from '../types/audit'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

const AUDIT_EVENTS_URL = `${API_BASE_URL}/api/audit/events`

// The audit API enforces a maximum limit of 200 per page
// (see backend/app/api/audit.py MAX_LIMIT).
const PAGE_LIMIT = 200

// Safety cap to prevent runaway pagination against a very large audit table.
// 10 pages x 200 = 2,000 events is ample for an overview dashboard.
const MAX_PAGES = 10

export class AuditServiceError extends Error {
  public readonly status: number | null
  public readonly retryable: boolean

  constructor(message: string, status: number | null = null, retryable = false) {
    super(message)
    this.name = 'AuditServiceError'
    this.status = status
    this.retryable = retryable
  }
}

/**
 * Fetch every audit event from the backend, paginating through all pages.
 *
 * Returns all events plus a flag indicating whether the complete set was
 * retrieved (``dataComplete`` is false only if the safety cap was hit).
 */
export async function fetchAllAuditEvents(
  signal?: AbortSignal,
): Promise<{ events: AuditEventRead[]; total: number; dataComplete: boolean }> {
  const allEvents: AuditEventRead[] = []
  let offset = 0
  let total = 0
  let dataComplete = true

  for (let page = 0; page < MAX_PAGES; page += 1) {
    const url = new URL(AUDIT_EVENTS_URL)
    url.searchParams.set('limit', String(PAGE_LIMIT))
    url.searchParams.set('offset', String(offset))

    const response = await fetch(url.toString(), {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    })

    if (!response.ok) {
      throw new AuditServiceError(
        `Audit events request failed (HTTP ${response.status})`,
        response.status,
        response.status >= 500 || response.status === 429,
      )
    }

    let body: AuditEventListResponse
    try {
      body = (await response.json()) as AuditEventListResponse
    } catch (exc) {
      throw new AuditServiceError(
        'Audit events response could not be parsed.',
        null,
        false,
      )
    }

    total = body.total ?? 0
    const pageEvents = body.items ?? body.events ?? []
    allEvents.push(...pageEvents)

    // Stop when we have retrieved every event the backend reports.
    if (allEvents.length >= total) {
      dataComplete = true
      break
    }

    offset += pageEvents.length
    if (pageEvents.length === 0) {
      // No more events to retrieve.
      dataComplete = true
      break
    }
  }

  if (allEvents.length < total) {
    dataComplete = false
  }

  return { events: allEvents, total, dataComplete }
}

/**
 * Terminal approval event types. An invocation awaiting approval is "pending"
 * when it has an APPROVAL_REQUIRED event but none of these terminal events.
 */
const TERMINAL_APPROVAL_EVENT_TYPES = new Set([
  'APPROVAL_APPROVED',
  'APPROVAL_REJECTED',
  'APPROVAL_EXPIRED',
])

/**
 * Compute overview metrics from audit events.
 *
 * Aggregation is deliberately keyed on ``invocation_id`` so that the multiple
 * lifecycle events belonging to a single tool request are never double-counted.
 *
 * - totalRequests: distinct invocation_id values
 * - allowed: count of POLICY_ALLOWED events (one policy decision per invocation)
 * - blocked: count of POLICY_BLOCKED events
 * - pending: invocations with APPROVAL_REQUIRED but no terminal approval event
 */
export function computeOverviewMetrics(
  events: AuditEventRead[],
): OverviewMetrics {
  const uniqueInvocations = new Set<string>()
  const requiredApprovalInvocations = new Set<string>()
  const resolvedApprovalInvocations = new Set<string>()

  let allowed = 0
  let blocked = 0

  for (const event of events) {
    if (event.invocation_id) {
      uniqueInvocations.add(event.invocation_id)
    }

    switch (event.event_type) {
      case 'POLICY_ALLOWED':
        allowed += 1
        break
      case 'POLICY_BLOCKED':
        blocked += 1
        break
      case 'APPROVAL_REQUIRED':
        if (event.invocation_id) {
          requiredApprovalInvocations.add(event.invocation_id)
        }
        break
      default:
        if (
          event.invocation_id &&
          TERMINAL_APPROVAL_EVENT_TYPES.has(event.event_type)
        ) {
          resolvedApprovalInvocations.add(event.invocation_id)
        }
        break
    }
  }

  let pending = 0
  for (const invocationId of requiredApprovalInvocations) {
    if (!resolvedApprovalInvocations.has(invocationId)) {
      pending += 1
    }
  }

  return {
    totalRequests: uniqueInvocations.size,
    allowed,
    blocked,
    pending,
    totalEvents: events.length,
    dataComplete: true,
  }
}

/**
 * Human-readable label for an audit event type.
 */
export function eventTypeLabel(eventType: string): string {
  const LABELS: Record<string, string> = {
    TOOL_INVOCATION_RECEIVED: 'Invocation received',
    POLICY_ALLOWED: 'Policy allowed',
    POLICY_BLOCKED: 'Policy blocked',
    APPROVAL_REQUIRED: 'Approval required',
    APPROVAL_APPROVED: 'Approval approved',
    APPROVAL_REJECTED: 'Approval rejected',
    APPROVAL_EXPIRED: 'Approval expired',
    TOOL_EXECUTION_STARTED: 'Execution started',
    TOOL_EXECUTION_SUCCEEDED: 'Execution succeeded',
    TOOL_EXECUTION_FAILED: 'Execution failed',
  }
  return LABELS[eventType] ?? eventType
}

/**
 * Format an ISO-8601 timestamp into a compact local date/time string.
 * Falls back to the raw value if it cannot be parsed.
 */
export function formatEventTimestamp(timestamp: string | null): string {
  if (!timestamp) {
    return '—'
  }
  try {
    const date = new Date(timestamp)
    if (Number.isNaN(date.getTime())) {
      return timestamp
    }
    return date.toLocaleString(undefined, {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return timestamp
  }
}

/**
 * Shorten a correlation id for display while keeping it distinguishable.
 */
export function shortenId(value: string | null, length = 8): string {
  if (!value) {
    return '—'
  }
  if (value.length <= length) {
    return value
  }
  return `${value.slice(0, length)}…`
}

/**
 * Status colour mapping for event display, consistent with the SOC palette.
 */
export function decisionColor(policyDecision: string | null): string {
  switch (policyDecision) {
    case 'ALLOW':
      return 'text-green'
    case 'BLOCK':
      return 'text-red'
    case 'REQUIRE_APPROVAL':
      return 'text-amber'
    default:
      return 'text-text-muted'
  }
}
