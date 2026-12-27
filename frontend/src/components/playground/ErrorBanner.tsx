import Icon from '../ui/Icon'

interface ErrorBannerProps {
  message: string
  onDismiss: () => void
}

export default function ErrorBanner({ message, onDismiss }: ErrorBannerProps) {
  return (
    <div
      role="alert"
      className="rounded-xl border border-red/30 bg-red/10 p-4"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex gap-2">
          <Icon name="alert" className="mt-0.5 h-5 w-5 shrink-0 text-red" />
          <div>
            <p className="text-sm font-bold text-red">Backend error</p>
            <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-red">
              {message}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="rounded-md border border-red/30 bg-surface px-2.5 py-1.5 text-xs font-semibold text-red hover:bg-red/5"
        >
          Dismiss
        </button>
      </div>
    </div>
  )
}