import Icon from './Icon'
import Card from './Card'

type SectionPlaceholderIcon = 'layout' | 'terminal' | 'shield' | 'flask'

interface SectionPlaceholderProps {
  message: string
  detail?: string
  icon?: SectionPlaceholderIcon
}

export default function SectionPlaceholder({
  message,
  detail,
  icon,
}: SectionPlaceholderProps) {
  return (
    <Card className="text-center py-10 lg:py-14">
      {icon && (
        <div className="mx-auto mb-3">
          <Icon name={icon} className="h-8 w-8 text-text-dim" />
        </div>
      )}
      <p className="text-sm text-text-muted">{message}</p>
      {detail && (
        <p className="mt-1 text-xs text-text-dim">{detail}</p>
      )}
    </Card>
  )
}
