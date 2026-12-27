import { useEffect, useRef, useState } from 'react'

import Icon from '../ui/Icon'

export interface CopyButtonProps {
  value: string
  label?: string
  className?: string
}

export default function CopyButton({
  value,
  label = 'Copy',
  className,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false)
  const timerRef = useRef<number | null>(null)

  useEffect(
    () => () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
    },
    []
  )

  async function handleCopy(): Promise<void> {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
      timerRef.current = window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopied(false)
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 rounded-md border border-border bg-surface px-2 py-1 text-xs font-medium text-text-muted transition-colors hover:border-border-muted hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${className ?? ''}`}
      title={copied ? 'Copied' : `Copy ${label.toLowerCase()}`}
    >
      <Icon
        name={copied ? 'check' : 'copy'}
        className="h-3.5 w-3.5"
        aria-hidden="true"
      />
      {copied ? 'Copied' : label}
    </button>
  )
}