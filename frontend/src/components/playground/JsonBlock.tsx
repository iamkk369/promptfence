interface JsonBlockProps {
  value: unknown
  label?: string
}

export default function JsonBlock({ value, label }: JsonBlockProps) {
  let rendered = '—'
  if (value !== null && value !== undefined) {
    try {
      rendered = JSON.stringify(value, null, 2)
    } catch {
      rendered = String(value)
    }
  }

  return (
    <div>
      {label && (
        <p className="mb-1 text-xs font-semibold uppercase tracking-wider text-text-dim">
          {label}
        </p>
      )}
      <pre className="max-h-96 overflow-auto rounded-lg border border-border bg-bg p-3 text-xs leading-relaxed text-text-muted">
        {rendered}
      </pre>
    </div>
  )
}