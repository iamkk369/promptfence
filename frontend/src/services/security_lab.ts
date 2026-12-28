/**
 * PromptFence M8.5 — Security Lab service.
 *
 * Calls the verified backend endpoints:
 *   GET  /api/security-lab/scenarios  -> ScenarioSummary[]
 *   POST /api/security-lab/run        -> LabReport
 *
 * All execution is simulated: the vulnerable baseline is a deliberately
 * permissive mock, and the protected path runs through the real Secure Tool
 * Gateway + Policy Engine. No real tools or external side effects.
 */

import type {
  LabReport,
  ScenarioSummary,
} from '../types/security_lab'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

const SCENARIOS_URL = `${API_BASE_URL}/api/security-lab/scenarios`
const RUN_URL = `${API_BASE_URL}/api/security-lab/run`

export class SecurityLabError extends Error {
  readonly status: number | null
  readonly detail: string

  constructor(detail: string, status: number | null = null) {
    super(detail)
    this.name = 'SecurityLabError'
    this.status = status
    this.detail = detail
  }
}

export function errorMessage(error: unknown): string {
  if (error instanceof SecurityLabError) {
    return error.detail
  }
  if (error instanceof Error) {
    return error.message
  }
  return 'Unknown error.'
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
    throw new SecurityLabError(
      `Cannot reach the Secure Tool Gateway at ${API_BASE_URL}. Check that the backend is running and reachable.`,
      null
    )
  }

  if (!response.ok) {
    const payload = await parseJson(response)
    let detail = 'Request failed.'
    if (payload && typeof payload === 'object') {
      const record = payload as { detail?: unknown }
      const d = record.detail
      if (typeof d === 'string') {
        detail = d
      }
    }
    throw new SecurityLabError(detail, response.status)
  }

  try {
    return (await response.json()) as T
  } catch {
    throw new SecurityLabError(
      'The gateway returned a response that could not be parsed as JSON.',
      response.status
    )
  }
}

export async function listScenarios(
  signal?: AbortSignal
): Promise<ScenarioSummary[]> {
  return requestJson<ScenarioSummary[]>(SCENARIOS_URL, {
    method: 'GET',
    headers: { Accept: 'application/json' },
  }, signal)
}

export async function runLab(signal?: AbortSignal): Promise<LabReport> {
  return requestJson<LabReport>(RUN_URL, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({}),
  }, signal)
}
