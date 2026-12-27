import StatusBadge from '../ui/StatusBadge'
import { useSidebar } from './AppLayout'
import Icon from '../ui/Icon'
interface PageHeaderProps {
  title: string
  description?: string
  badge?: {
    label: string
    variant: 'pending' | 'connected' | 'disconnected' | 'default'
  }
}

export default function PageHeader({
  title,
  description,
  badge,
}: PageHeaderProps) {
  const { isOpen, toggle } = useSidebar()

  return (
    <header className="sticky top-0 z-10 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-border bg-sidebar px-5 py-4">
      <div className="flex w-full flex-col lg:flex-row lg:items-center lg:justify-between w-full gap-3">
        <div className="flex w-full items-center gap-2 lg:gap-0">
          <button
            aria-expanded={isOpen}
            aria-label="Open navigation"
            className="inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-2 text-sm text-text hover:bg-sidebar-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-[#0a0f1c] md:hidden"
            onClick={toggle}
            type="button"
          >
            <Icon name="menu" className="h-5 w-5" />
            <span>Menu</span>
          </button>
          <div className="ml-3 flex items-start gap-2 lg:ml-0">
            <h1 className="font-bold text-sm tracking-tight text-text">{title}</h1>
            {description && (
              <p className="text-xs text-text-muted">{description}</p>
            )}
          </div>
        </div>

        <div className="flex items-center gap-3">
          {badge ? (
            <StatusBadge variant={badge.variant} label={badge.label} />
          ) : (
            <StatusBadge variant="pending" label="Integration pending" />
          )}
        </div>
      </div>
    </header>
  )
}
