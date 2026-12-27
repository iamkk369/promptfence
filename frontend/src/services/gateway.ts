/**
 * PromptFence M8.3 — Agent Playground gateway service.
 *
 * Every tool action goes through the Secure Tool Gateway. This module owns all
 * fetch logic and never imports or invokes a mock tool directly.
 *
 * Verified endpoints:
 *   POST /api/tools/invoke                       -> GatewayResult
 *   GET  /api/approvals/{approval_id}            -> ApprovalRequest
 *   POST /api/approvals/{approval_id}/approve    -> GatewayResult (body: { origin })
 *   POST /api/approvals/{approval_id}/reject     -> ApprovalRequest
 *   GET  /api/audit/correlation/{correlation_id} -> AuditEventList (read-only aid)
 *
 * The audit endpoint is used only to display the invocation ID and audit
 * references that the gateway response intentionally does not include. It is
 * non-fatal: the gateway response remains authoritative.
 */

import type { AuditEventListResponse } from '../types/audit'
import type {
  ApproveApprovalRequest,
  ApprovalRequest,
  ContentItem,
  GatewayResult,
  ToolInvocationRequest,
} from '../types/gateway'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

const INVOKE_URL = `${API_BASE_URL}/api/tools/invoke`
const AUDIT_CORRELATION_URL = `${API_BASE_URL}/api/audit/correlation`

const APPROVAL_LIMIT = 200

export class GatewayApiError extends Error {
  readonly status: number | null
  readonly detail: string
  readonly validation: string[]
  readonly retryable: boolean

  constructor(
    detail: string,
    status: number | null = null,
    validation: string[] = [],
    retryable = false
  ) {
    super(detail)
    this.name = 'GatewayApiError'
    this.status = status
    this.detail = detail
    this.validation = validation
    this.retryable = retryable
  }
}

export function errorMessage(error: unknown): string {
  if (error instanceof GatewayApiError) {
    return error.detail
  }
  if (error instanceof Error) {
    return error.message
  }
  return 'Unknown error.'
}

export function describeGatewayError(error: unknown): string {
  if (!(error instanceof GatewayApiError)) {
    return errorMessage(error)
  }

  const parts = [`HTTP ${error.status}`, error.detail]
  if (error.validation.length > 0) {
    parts.push(error.validation.join(' '))
  }
  const hint = hintForStatus(error.status)
  if (hint) {
    parts.push(hint)
  }
  return parts.join(' — ')
}

export function isAbortError(error: unknown): boolean {
  return (error as { name?: string } | null)?.name === 'AbortError'
}

interface NormalizedError {
  detail: string
  validation: string[]
}

function normalizeErrorPayload(payload: unknown): NormalizedError {
  if (typeof payload === 'string') {
    return { detail: payload, validation: [] }
  }

  if (payload && typeof payload === 'object') {
    const record = payload as { detail?: unknown }
    const detail = record.detail

    if (Array.isArray(detail)) {
      const validation = detail.map((item) => {
        if (item && typeof item === 'object' && 'msg' in item) {
          return String((item as { msg: unknown }).msg)
        }
        return String(item)
      })
      return {
        detail: `Invalid request. ${validation.join(' ')}`.trim(),
        validation,
      }
    }

    if (typeof detail === 'string') {
      return { detail, validation: [] }
    }

    if (detail && typeof detail === 'object') {
      return { detail: 'Invalid request.', validation: [JSON.stringify(detail)] }
    }
  }

  return { detail: 'Request failed.', validation: [] }
}

function hintForStatus(status: number | null): string | null {
  switch (status) {
    case 400:
      return 'The gateway rejected the request as invalid.'
    case 404:
      return 'The approval or resource was not found.'
    case 409:
      return 'The approval is already in a terminal or in-progress state.'
    case 410:
      return 'The approval has expired.'
    case 422:
      return 'The request payload failed schema validation.'
    case 500:
      return 'The gateway failed during execution. No result was returned.'
    case 503:
      return 'The gateway or audit service is unavailable and fail-closed.'
    default:
      return null
  }
}

async function parseJson(response: Response): Promise<unknown> {
  try {
    return await response.json()
  } catch {
    return null
  }
}

async function requestJson<T>(
  url: string,
  init: RequestInit,
  signal?: AbortSignal
): Promise<T> {
  let response: Response
  try {
    response = await fetch(url, { ...init, signal })
  } catch (exc) {
    if (isAbortError(exc)) {
      throw exc
    }
    throw new GatewayApiError(
      `Cannot reach the Secure Tool Gateway at ${API_BASE_URL}. Check that the backend is running and reachable.`,
      null,
      [],
      true
    )
  }

  if (!response.ok) {
    const payload = await parseJson(response)
    const { detail, validation } = normalizeErrorPayload(payload)
    throw new GatewayApiError(
      detail,
      response.status,
      validation,
      response.status === 429 ||
        (response.status !== null && response.status >= 500)
    )
  }

  try {
    return (await response.json()) as T
  } catch {
    throw new GatewayApiError(
      'The gateway returned a response that could not be parsed as JSON.',
      response.status,
      [],
      false
    )
  }
}

export async function invokeTool(
  request: ToolInvocationRequest,
  signal?: AbortSignal
): Promise<GatewayResult> {
  return requestJson<GatewayResult>(
    INVOKE_URL,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(request),
    },
    signal
  )
}

export async function getApproval(
  approvalId: string,
  signal?: AbortSignal
): Promise<ApprovalRequest> {
  return requestJson<ApprovalRequest>(
    `${API_BASE_URL}/api/approvals/${encodeURIComponent(approvalId)}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    signal
  )
}

export async function approveApproval(
  approvalId: string,
  origin: ContentItem,
  signal?: AbortSignal
): Promise<GatewayResult> {
  const body: ApproveApprovalRequest = { origin }
  return requestJson<GatewayResult>(
    `${API_BASE_URL}/api/approvals/${encodeURIComponent(approvalId)}/approve`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    },
    signal
  )
}

export async function rejectApproval(
  approvalId: string,
  signal?: AbortSignal
): Promise<ApprovalRequest> {
  return requestJson<ApprovalRequest>(
    `${API_BASE_URL}/api/approvals/${encodeURIComponent(approvalId)}/reject`,
    {
      method: 'POST',
      headers: { Accept: 'application/json' },
    },
    signal
  )
}

export async function fetchCorrelationAudit(
  correlationId: string,
  signal?: AbortSignal
): Promise<AuditEventListResponse> {
  const url = `${AUDIT_CORRELATION_URL}/${encodeURIComponent(
    correlationId
  )}?limit=${APPROVAL_LIMIT}`
  return requestJson<AuditEventListResponse>(url, {
    method: 'GET',
    headers: { Accept: 'application/json' },
  }, signal)
}