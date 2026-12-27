import { useSidebar } from './AppLayout'
import NavigationItem from './NavigationItem'

const NAV_ITEMS = [
  { label: 'Overview', to: '/overview', icon: 'layout' },
  { label: 'Agent Playground', to: '/playground', icon: 'terminal' },
  { label: 'Policies & Approvals', to: '/policies', icon: 'shield' },
  { label: 'Security Lab', to: '/security-lab', icon: 'flask' },
] as const

interface SidebarProps {
  isOpen: boolean
}

export default function Sidebar({ isOpen }: SidebarProps) {
  const { toggle } = useSidebar()

  return (
    <aside
      className={`fixed inset-y-0 left-0 z-20 h-full w-64 border-r border-border bg-sidebar text-text flex flex-col transform transition-transform duration-200 ease-in-out sm:static sm:flex-shrink-0 sm:translate-x-0 ${isOpen ? 'translate-x-0' : 'translate-x-full'}`}
    >
      <div className="flex items-center gap-2.5 px-5 py-5 border-b border-border">
        <div className="h-8 w-8 rounded bg-primary text-bg flex items-center justify-center font-bold text-sm tracking-tighter">
          PF
        </div>
        <div>
          <div className="font-bold text-sm tracking-tight">PromptFence</div>
          <div className="text-xs text-text-dim">AI Agent Security Gateway</div>
        </div>
      </div>

      <nav className="flex-1 px-3 space-y-0.5" aria-label="Main navigation">
        {NAV_ITEMS.map((item) => (
          <NavigationItem key={item.to} to={item.to} label={item.label} icon={item.icon} />
        ))}
      </nav>

      {isOpen && (
        <button
          className="px-5 py-3 text-xs font-semibold text-text-muted sm:hidden hover:text-text"
          onClick={toggle}
        >
          Close
        </button>
      )}
    </aside>
  )
}
