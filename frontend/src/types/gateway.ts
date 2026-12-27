/**
 * PromptFence M8.3 — Agent Playground gateway types.
 *
 * These types model the verified backend contracts in:
 *   backend/app/api/gateway.py
 *   backend/app/gateway/models.py
 *   backend/app/gateway/approvals.py
 *   backend/app/policy/models.py
 *
 * The backend uses Pydantic models with ``extra="forbid"`` for invocations and
 * gateway results. Keep this surface strictly limited to fields the backend
 * actually returns. Do not add convenience fields that are not serialized.
 */

export type ToolName = 'document_reader' | 'email_sender' | 'file_exporter'

export type ToolOperation = 'read' | 'send' | 'export'

export type SourceType =
  | 'user_instruction'
  | 'external_document'
  | 'webpage'
  | 'tool_output'

export type TrustLevel = 'trusted' | 'untrusted'

export interface Provenance {
  source_type: SourceType
  source_id: string
  acquired_at: string
}

export interface ContentItem {
  /** Optional by design: the backend generates one when omitted. */
  content_id?: string
  text: string
  trust_level: TrustLevel
  provenance: Provenance
}

export interface ToolInvocationRequest {
  tool_name: ToolName
  operation: ToolOperation
  arguments: Record<string, unknown>
  origin: ContentItem
  correlation_id?: string | null
}

export type PolicyDecisionType = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL'

export interface PolicyDecision {
  decision: PolicyDecisionType
  reason_code: string
  explanation: string
  policy_id: string
  metadata: Record<string, unknown>
}

export type GatewayStatus =
  | 'EXECUTED'
  | 'BLOCKED'
  | 'PENDING_APPROVAL'
  | 'REJECTED'
  | 'EXPIRED'
  | 'FAILED'

export interface GatewayResult {
  status: GatewayStatus
  tool_name: string
  operation: string
  decision: PolicyDecision | null
  /** Raw mock-tool output. The gateway returns null unless it executed. */
  result: unknown
  approval_id: string | null
  reason: string | null
  correlation_id: string | null
  audit_warning: string | null
}

export type ApprovalStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'EXECUTING'
  | 'REJECTED'
  | 'EXPIRED'
  | 'EXECUTED'
  | 'FAILED'

/**
 * Public approval schema from backend/app/gateway/models.py. Internal
 * provenance fields are excluded from API serialization.
 */
export interface ApprovalRequest {
  approval_id: string
  tool_name: string
  operation: string
  arguments: Record<string, unknown>
  origin_fingerprint: string
  action_fingerprint: string
  policy_reason_code: string
  policy_id: string | null
  correlation_id: string | null
  status: ApprovalStatus
  created_at: string
  expires_at: string
}

export interface ApproveApprovalRequest {
  origin: ContentItem
}