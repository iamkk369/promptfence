type StatusVariant = 'pending' | 'connected' | 'disconnected' | 'default'

const VARIANT_CLASSES: Record<StatusVariant, string> = {
  pending: 'bg-amber/10 text-amber border-amber/30',
  connected: 'bg-green/10 text-green border-green/30',
  disconnected: 'bg-red/10 text-red border-red/30',
  default: 'bg-border text-text-muted border-border',
}

interface StatusBadgeProps {
  variant?: StatusVariant
  label: string
  className?: string
}

export default function StatusBadge({ variant = 'default', label, className }: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full border border-solid px-2.5 py-1 text-xs font-semibold ${VARIANT_CLASSES[variant]} ${className ?? ''}`}
      aria-hidden="true"
    >
      <span className="h-2 w-2 rounded-full" aria-hidden="true" />
      {label}
    </span>
  )
}
