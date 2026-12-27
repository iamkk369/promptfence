import { useRouteMatch } from '../../router'
import { Link } from '../../router'
import Icon from '../ui/Icon'

interface NavigationItemProps {
  to: string
  label: string
  icon: 'layout' | 'terminal' | 'shield' | 'flask'
}

export default function NavigationItem({ to, label, icon }: NavigationItemProps) {
  const isActive = useRouteMatch(to)

  return (
    <Link
      to={to}
      className={`flex items-center gap-3 px-4 py-3 text-sm font-medium rounded-lg transition-colors ${isActive ? 'bg-sidebar-active text-primary' : 'text-text-muted hover:bg-sidebar-hover hover:text-text'}`}
      aria-current={isActive ? 'page' : undefined}
    >
      <Icon name={icon} className="h-5 w-5 shrink-0" />
      <span>{label}</span>
    </Link>
  )
}
