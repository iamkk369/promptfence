/**
 * PromptFence M8.2 — Overview dashboard types.
 *
 * These types model the existing read-only backend audit API
 * (``GET /api/audit/events``). No backend contract is assumed beyond what
 * ``backend/app/api/audit.py`` actually declares.
 */

export interface AuditEventRead {
  event_id: string
  correlation_id: string
  invocation_id: string
  event_type: string
  timestamp: string
  source_type: string | null
  trust_level: string | null
  source_id: string | null
  tool_name: string | null
  operation: string | null
  policy_decision: string | null
  policy_reason_code: string | null
  policy_id: string | null
  approval_id: string | null
  approval_state: string | null
  execution_outcome: string | null
  error_classification: string | null
  details: Record<string, unknown>
}

export interface AuditEventListResponse {
  items: AuditEventRead[]
  events: AuditEventRead[]
  total: number
  limit: number
  offset: number
}

/**
 * Aggregated overview metrics derived from audit events.
 *
 * A metric is ``null`` when it could not be established (for example the
 * backend is unreachable). A metric is ``0`` only when the backend confirmed
 * an empty result (successful response with no matching events).
 */
export interface OverviewMetrics {
  totalRequests: number | null
  allowed: number | null
  blocked: number | null
  pending: number | null
  totalEvents: number
  dataComplete: boolean
}

export type LoadState = 'idle' | 'loading' | 'success' | 'error'

export interface OverviewData {
  metrics: OverviewMetrics
  events: AuditEventRead[]
  state: LoadState
  error: string | null
}

export interface OverviewErrorInfo {
  message: string
  retryable: boolean
}
