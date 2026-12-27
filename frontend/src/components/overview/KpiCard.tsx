/**
 * PromptFence M8.2 — Reusable KPI metric card.
 *
 * Displays a single headline metric with an honest unavailable state when the
 * value could not be established from the backend.
 */

interface KpiCardProps {
  title: string
  value: number | null
  unavailableLabel?: string
  accent: 'primary' | 'green' | 'red' | 'amber'
}

const ACCENT_CLASSES: Record<KpiCardProps['accent'], string> = {
  primary: 'border-primary text-primary',
  green: 'border-green text-green',
  red: 'border-red text-red',
  amber: 'border-amber text-amber',
}

export default function KpiCard({
  title,
  value,
  unavailableLabel = 'Unavailable',
  accent = 'primary',
}: KpiCardProps) {
  const isUnavailable = value === null
  const displayValue = isUnavailable ? unavailableLabel : String(value)

  return (
    <div
      className={`rounded-xl border border-solid bg-surface p-4 ${ACCENT_CLASSES[accent]}`}
    >
      <p className="text-xs font-medium text-text-muted uppercase tracking-wider mb-2">
        {title}
      </p>
      <p className={`text-2xl font-bold ${isUnavailable ? 'text-text-dim' : ''}`}>
        {displayValue}
      </p>
    </div>
  )
}
