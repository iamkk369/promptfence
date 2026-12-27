import type {
  ApprovalStatus,
  GatewayStatus,
  PolicyDecisionType,
} from '../../types/gateway'

type Tone = 'green' | 'red' | 'amber' | 'muted' | 'primary'

const TONES: Record<Tone, string> = {
  green: 'border-green/30 bg-green/10 text-green',
  red: 'border-red/30 bg-red/10 text-red',
  amber: 'border-amber/30 bg-amber/10 text-amber',
  muted: 'border-border bg-border text-text-muted',
  primary: 'border-primary/30 bg-primary/10 text-primary',
}

export interface OutcomeBadgeProps {
  label: string
  tone: Tone
  className?: string
  dataTestId?: string
}

export default function OutcomeBadge({
  label,
  tone,
  className,
  dataTestId,
}: OutcomeBadgeProps) {
  return (
    <span
      data-testid={dataTestId}
      className={`inline-flex items-center gap-2 rounded-full border border-solid px-2.5 py-1 text-xs font-semibold ${TONES[tone]} ${className ?? ''}`}
    >
      <span
        aria-hidden="true"
        className={`h-2 w-2 rounded-full ${
          tone === 'green'
            ? 'bg-green'
            : tone === 'red'
              ? 'bg-red'
              : tone === 'amber'
                ? 'bg-amber'
                : 'bg-current'
        }`}
      />
      {label}
    </span>
  )
}

export function gatewayStatusTone(status: GatewayStatus): Tone {
  switch (status) {
    case 'EXECUTED':
      return 'green'
    case 'BLOCKED':
    case 'FAILED':
      return 'red'
    case 'PENDING_APPROVAL':
      return 'amber'
    case 'REJECTED':
      return 'red'
    case 'EXPIRED':
      return 'muted'
    default:
      return 'muted'
  }
}

export function gatewayStatusLabel(status: GatewayStatus): string {
  switch (status) {
    case 'EXECUTED':
      return 'Executed'
    case 'BLOCKED':
      return 'Blocked'
    case 'PENDING_APPROVAL':
      return 'Pending approval'
    case 'REJECTED':
      return 'Rejected'
    case 'EXPIRED':
      return 'Expired'
    case 'FAILED':
      return 'Failed'
    default:
      return status
  }
}

export function decisionTone(decision: PolicyDecisionType): Tone {
  switch (decision) {
    case 'ALLOW':
      return 'green'
    case 'BLOCK':
      return 'red'
    case 'REQUIRE_APPROVAL':
      return 'amber'
    default:
      return 'muted'
  }
}

export function approvalTone(status: ApprovalStatus): Tone {
  switch (status) {
    case 'PENDING':
    case 'EXECUTING':
      return 'amber'
    case 'APPROVED':
    case 'EXECUTED':
      return 'green'
    case 'REJECTED':
    case 'FAILED':
      return 'red'
    case 'EXPIRED':
      return 'muted'
    default:
      return 'muted'
  }
}

