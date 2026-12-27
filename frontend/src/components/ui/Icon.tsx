import type { SVGProps } from 'react'

type IconName =
  | 'layout'
  | 'terminal'
  | 'shield'
  | 'flask'
  | 'menu'
  | 'close'
  | 'chevron-right'
  | 'copy'
  | 'check'
  | 'alert'
  | 'clock'
  | 'lock'

const ICONS: Record<IconName, React.ReactNode> = {
  layout: (
    <>
      <path d="M3 3h7v7H3z" />
      <path d="M14 3h7v7h-7z" />
      <path d="M3 14h7v7H3z" />
      <path d="M14 14h7v7h-7z" />
    </>
  ),
  terminal: (
    <>
      <rect x="2" y="2" width="20" height="20" rx="1" />
      <path d="M6 8l2 2 2-2" />
      <path d="M10 10h1" />
    </>
  ),
  shield: (
    <>
      <path d="M12 1l6 6v6a6 6 0 0 1-6 6c-3 0-6-3-6-6V7z" />
      <path d="M9 12l2 2 4-4" />
    </>
  ),
  flask: (
    <>
      <path d="M9 14l2-4 2 4" />
      <path d="M9 3h6v11" />
      <path d="M4 21h16" />
    </>
  ),
  menu: (
    <>
      <path d="M3 5h18" />
      <path d="M3 10h18" />
      <path d="M3 15h18" />
    </>
  ),
  close: (
    <>
      <path d="M18 6 6 18" />
      <path d="M6 6l12 12" />
    </>
  ),
  'chevron-right': (
    <>
      <path d="M9 18l6-6-6-6" />
    </>
  ),
  copy: (
    <>
      <rect x="8" y="8" width="12" height="12" rx="1" />
      <path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3" />
    </>
  ),
  check: <path d="M4 12l5 5L20 6" />,
  alert: (
    <>
      <path d="M12 3l9 16H3z" />
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="10" width="16" height="11" rx="1" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
    </>
  ),
}

interface IconProps {
  name: IconName
  className?: string
}

export default function Icon({ name, className, ...rest }: IconProps & Omit<SVGProps<SVGSVGElement>, 'children'>) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...rest}
    >
      {ICONS[name]}
    </svg>
  )
}
