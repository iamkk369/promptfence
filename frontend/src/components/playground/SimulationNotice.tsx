import Icon from '../ui/Icon'

export default function SimulationNotice() {
  return (
    <div className="flex gap-3 rounded-xl border border-amber/30 bg-amber/10 p-4">
      <Icon name="shield" className="mt-0.5 h-5 w-5 shrink-0 text-amber" />
      <div className="text-xs leading-relaxed text-text-muted">
        <p className="font-semibold text-amber">
          Simulated tool gateway — no real side effects
        </p>
        <p className="mt-1">
          Tool calls are executed only by the backend mock tool registry after
          the policy engine and audit log. No real emails are sent and no
          arbitrary host files are read or written. Approval decisions are
          always enforced by the backend.
        </p>
      </div>
    </div>
  )
}