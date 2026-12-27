import { useCallback, useEffect, useRef, useState } from 'react'

import PageHeader from '../components/layout/PageHeader'
import AuditPanel from '../components/playground/AuditPanel'
import ApprovalPanel from '../components/playground/ApprovalPanel'
import ErrorBanner from '../components/playground/ErrorBanner'
import InvocationForm from '../components/playground/InvocationForm'
import SecurityDecisionPanel from '../components/playground/SecurityDecisionPanel'
import SimulationNotice from '../components/playground/SimulationNotice'
import Card from '../components/ui/Card'
import Icon from '../components/ui/Icon'
import {
  approveApproval,
  describeGatewayError,
  fetchCorrelationAudit,
  getApproval,
  invokeTool,
  rejectApproval,
} from '../services/gateway'
import type { AuditEventListResponse } from '../types/audit'
import type { BusyAction } from '../types/playground'
import type {
  ApprovalRequest,
  ContentItem,
  GatewayResult,
  ToolInvocationRequest,
} from '../types/gateway'

const APPROVAL_POLL_INTERVAL_MS = 20_000

export default function PlaygroundPage() {
  const [result, setResult] = useState<GatewayResult | null>(null)
  const [approval, setApproval] = useState<ApprovalRequest | null>(null)
  const [approvalError, setApprovalError] = useState<string | null>(null)
  const [audit, setAudit] = useState<AuditEventListResponse | null>(null)
  const [auditLoading, setAuditLoading] = useState(false)
  const [auditError, setAuditError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<BusyAction | null>(null)

  const submitInFlight = useRef(false)
  const actionInFlight = useRef(false)
  const lastOriginRef = useRef<ContentItem | null>(null)
  const auditRequestId = useRef(0)

  const activeApprovalId =
    approval?.approval_id ?? result?.approval_id ?? null

  const loadAudit = useCallback(
    async (correlationId: string) => {
      const requestId = ++auditRequestId.current
      setAuditLoading(true)
      setAuditError(null)
      try {
        const body = await fetchCorrelationAudit(correlationId)
        if (requestId === auditRequestId.current) {
          setAudit(body)
        }
      } catch (exc) {
        if (requestId === auditRequestId.current) {
          setAudit(null)
          setAuditError(describeGatewayError(exc))
        }
      } finally {
        if (requestId === auditRequestId.current) {
          setAuditLoading(false)
        }
      }
    },
    []
  )

  const refreshApproval = useCallback(
    async (options: { silent?: boolean } = {}) => {
      if (!activeApprovalId || actionInFlight.current) {
        return
      }

      actionInFlight.current = true
      if (!options.silent) {
        setBusy('refresh')
        setApprovalError(null)
      }

      try {
        const refreshed = await getApproval(activeApprovalId)
        setApproval(refreshed)
        if (!options.silent) {
          setApprovalError(null)
        }
      } catch (exc) {
        if (!options.silent) {
          setApprovalError(describeGatewayError(exc))
        }
      } finally {
        actionInFlight.current = false
        if (!options.silent) {
          setBusy(null)
        }
      }
    },
    [activeApprovalId]
  )

  const approvalLive =
    approval !== null &&
    ['PENDING', 'APPROVED', 'EXECUTING'].includes(approval.status)

  const approvalPending =
    activeApprovalId !== null &&
    (approvalLive ||
      (approval === null && result?.status === 'PENDING_APPROVAL'))

  useEffect(() => {
    if (!approvalPending || busy) {
      return
    }
    const timer = window.setInterval(() => {
      void refreshApproval({ silent: true })
    }, APPROVAL_POLL_INTERVAL_MS)
    return () => window.clearInterval(timer)
  }, [approvalPending, busy, refreshApproval])

  const handleSubmit = useCallback(
    async (request: ToolInvocationRequest, origin: ContentItem) => {
      if (submitInFlight.current || busy) {
        return
      }

      submitInFlight.current = true
      lastOriginRef.current = origin
      setBusy('submit')
      setError(null)
      setApprovalError(null)
      setResult(null)
      setApproval(null)
      setAudit(null)
      setAuditError(null)

      try {
        const response = await invokeTool(request)
        setResult(response)

        if (response.approval_id) {
          try {
            setApproval(await getApproval(response.approval_id))
          } catch (exc) {
            setApprovalError(describeGatewayError(exc))
          }
        } else {
          setApproval(null)
        }

        if (response.correlation_id) {
          await loadAudit(response.correlation_id)
        } else {
          setAudit(null)
          setAuditError(
            'The gateway response did not include a correlation ID.'
          )
        }
      } catch (exc) {
        setError(describeGatewayError(exc))
      } finally {
        submitInFlight.current = false
        setBusy(null)
      }
    },
    [busy, loadAudit]
  )

  const handleApprove = useCallback(async () => {
    const id = activeApprovalId
    const origin = lastOriginRef.current

    if (!id || !origin) {
      setApprovalError(
        'This approval is missing the origin bound at submission time. Submit the invocation again.'
      )
      return
    }
    if (actionInFlight.current || busy) {
      return
    }

    actionInFlight.current = true
    setBusy('approve')
    setApprovalError(null)

    try {
      const execution = await approveApproval(id, origin)
      setResult(execution)

      try {
        const refreshed = await getApproval(id)
        setApproval(refreshed)
        setApprovalError(null)
      } catch (exc) {
        setApprovalError(
          `Execution completed, but the approval status could not be refreshed: ${describeGatewayError(
            exc
          )}`
        )
      }

      if (execution.correlation_id) {
        await loadAudit(execution.correlation_id)
      }
    } catch (exc) {
      const message = describeGatewayError(exc)
      try {
        const refreshed = await getApproval(id)
        setApproval(refreshed)
        setApprovalError(refreshed.status === 'PENDING' ? message : null)
      } catch {
        setApprovalError(message)
      }
    } finally {
      actionInFlight.current = false
      setBusy(null)
    }
  }, [activeApprovalId, busy, loadAudit])

  const handleReject = useCallback(async () => {
    const id = activeApprovalId

    if (!id || actionInFlight.current || busy) {
      return
    }

    actionInFlight.current = true
    setBusy('reject')
    setApprovalError(null)

    try {
      const rejected = await rejectApproval(id)
      setApproval(rejected)

      try {
        const refreshed = await getApproval(id)
        setApproval(refreshed)
      } catch (exc) {
        setApprovalError(
          `Rejection recorded, but the approval status could not be refreshed: ${describeGatewayError(
            exc
          )}`
        )
      }

      if (result?.correlation_id) {
        await loadAudit(result.correlation_id)
      }
    } catch (exc) {
      const message = describeGatewayError(exc)
      try {
        const refreshed = await getApproval(id)
        setApproval(refreshed)
        setApprovalError(refreshed.status === 'PENDING' ? message : null)
      } catch {
        setApprovalError(message)
      }
    } finally {
      actionInFlight.current = false
      setBusy(null)
    }
  }, [activeApprovalId, busy, result?.correlation_id, loadAudit])

  const handleRefreshApproval = useCallback(() => {
    void refreshApproval({})
  }, [refreshApproval])

  const handleRefreshAudit = useCallback(() => {
    if (result?.correlation_id) {
      void loadAudit(result.correlation_id)
    }
  }, [result?.correlation_id, loadAudit])

  const dismissError = useCallback(() => setError(null), [])

  return (
    <>
      <PageHeader
        title="Agent Playground"
        description="Submit a simulated tool invocation and inspect the actual gateway decision, execution result, and approval workflow."
        badge={{ label: 'Live gateway', variant: 'connected' }}
      />

      <div className="space-y-6">
        <SimulationNotice />

        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2 xl:items-start">
          <div className="space-y-6">
            <InvocationForm
              onSubmit={handleSubmit}
              disabled={busy !== null}
            />
          </div>

          <div className="space-y-6">
            {error && <ErrorBanner message={error} onDismiss={dismissError} />}

            {result ? (
              <SecurityDecisionPanel result={result} approval={approval} />
            ) : (
              <Card>
                <div className="flex items-start gap-3">
                  <Icon
                    name="terminal"
                    className="mt-0.5 h-6 w-6 shrink-0 text-text-dim"
                  />
                  <div>
                    <h2 className="text-sm font-bold text-text">
                      No invocation yet
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-text-muted">
                      Configure a mock tool and submit it. The gateway decision,
                      execution result or pending approval, identifiers, and
                      audit references will appear here.
                    </p>
                  </div>
                </div>
              </Card>
            )}

            {result?.approval_id && (
              <ApprovalPanel
                approval={approval}
                approvalId={result.approval_id}
                result={result}
                busy={busy}
                error={approvalError}
                onApprove={handleApprove}
                onReject={handleReject}
                onRefresh={handleRefreshApproval}
              />
            )}

            <AuditPanel
              correlationId={result?.correlation_id ?? null}
              audit={audit}
              loading={auditLoading}
              error={auditError}
              onRefresh={handleRefreshAudit}
            />
          </div>
        </div>
      </div>
    </>
  )
}