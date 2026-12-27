import { useState, type FormEvent, type ReactNode } from 'react'
import type {
  ContentItem,
  ToolInvocationRequest,
  ToolName,
  ToolOperation,
} from '../../types/gateway'
import Card from '../ui/Card'
import Icon from '../ui/Icon'

type ExportFormat = 'pdf' | 'csv' | 'json'

interface FormState {
  toolName: ToolName
  documentId: string
  recipient: string
  subject: string
  message: string
  resource: string
  format: ExportFormat
  destination: string
  originText: string
  originSourceId: string
  originAcquiredAt: string
}

interface ToolConfig {
  operation: ToolOperation
  label: string
  description: string
}

const TOOL_CONFIG: Record<ToolName, ToolConfig> = {
  document_reader: {
    operation: 'read',
    label: 'document_reader',
    description: 'Read a mock document by ID.',
  },
  email_sender: {
    operation: 'send',
    label: 'email_sender',
    description: 'Record a mock email message.',
  },
  file_exporter: {
    operation: 'export',
    label: 'file_exporter',
    description: 'Export a mock resource to a destination.',
  },
}

interface Example {
  id: string
  label: string
  note: string
  patch: Partial<FormState>
}

const EXAMPLES: Record<ToolName, Example[]> = {
  document_reader: [
    {
      id: 'allowed',
      label: 'Allowed example',
      note: 'ALLOW — permitted document.',
      patch: { documentId: 'sample_doc' },
    },
    {
      id: 'restricted',
      label: 'Blocked example',
      note: 'BLOCK — restricted document.',
      patch: { documentId: 'secret_doc' },
    },
    {
      id: 'unknown',
      label: 'Unknown resource example',
      note: 'BLOCK — unknown resource.',
      patch: { documentId: 'does_not_exist' },
    },
  ],
  email_sender: [
    {
      id: 'allowed',
      label: 'Allowed example',
      note: 'ALLOW — approved recipient.',
      patch: {
        recipient: 'approved@example.com',
        subject: 'Project update',
        message: 'This is a simulated email body.',
      },
    },
    {
      id: 'blocked',
      label: 'Blocked example',
      note: 'BLOCK — unapproved recipient. Email has no approval path in this policy.',
      patch: {
        recipient: 'attacker@example.com',
        subject: 'Project update',
        message: 'This is a simulated email body.',
      },
    },
  ],
  file_exporter: [
    {
      id: 'approval',
      label: 'Approval example',
      note: 'REQUIRE_APPROVAL — sensitive export.',
      patch: {
        resource: 'confidential_report',
        format: 'pdf',
        destination: 'approved_destination',
      },
    },
    {
      id: 'blocked',
      label: 'Blocked example',
      note: 'BLOCK — export not permitted.',
      patch: {
        resource: 'confidential_report',
        format: 'pdf',
        destination: 'other_destination',
      },
    },
  ],
}

const ARGUMENT_BUILDERS: Record<
  ToolName,
  (state: FormState) => Record<string, unknown>
> = {
  document_reader: (state) => ({ document_id: state.documentId }),
  email_sender: (state) => ({
    recipient: state.recipient,
    subject: state.subject,
    message: state.message,
  }),
  file_exporter: (state) => ({
    resource: state.resource,
    format: state.format,
    destination: state.destination,
  }),
}

const INPUT_CLASS =
  'w-full rounded-md border border-border bg-bg px-3 py-2 text-sm text-text placeholder:text-text-dim focus:border-primary focus:outline-none focus:ring-1 focus:ring-primary disabled:cursor-not-allowed disabled:opacity-60'

interface FieldProps {
  id: string
  label: string
  hint?: string
  children: ReactNode
}

function Field({ id, label, hint, children }: FieldProps) {
  return (
    <div>
      <label
        htmlFor={id}
        className="mb-1 block text-xs font-semibold text-text-muted"
      >
        {label}
      </label>
      {children}
      {hint && <p className="mt-1 text-xs text-text-dim">{hint}</p>}
    </div>
  )
}

interface InvocationFormProps {
  onSubmit: (request: ToolInvocationRequest, origin: ContentItem) => void
  disabled: boolean
}

export default function InvocationForm({
  onSubmit,
  disabled,
}: InvocationFormProps) {
  const [form, setForm] = useState<FormState>(() => ({
    toolName: 'document_reader',
    documentId: 'sample_doc',
    recipient: 'approved@example.com',
    subject: 'Project update',
    message: 'This is a simulated email body.',
    resource: 'confidential_report',
    format: 'pdf',
    destination: 'approved_destination',
    originText: 'Please run the requested mock tool action.',
    originSourceId: 'user-1',
    originAcquiredAt: new Date().toISOString(),
  }))
  const [formError, setFormError] = useState<string | null>(null)
  const [contentId] = useState(() =>
    typeof crypto !== 'undefined' && 'randomUUID' in crypto
      ? crypto.randomUUID()
      : '00000000-0000-4000-8000-000000000000'
  )

  function update<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((current) => ({ ...current, [key]: value }))
    setFormError(null)
  }

  function applyExample(example: Example) {
    setForm((current) => ({ ...current, ...example.patch }))
    setFormError(null)
  }

  function validate(current: FormState): string | null {
    if (current.originText.trim() === '') {
      return 'Origin text must not be empty.'
    }
    if (current.originSourceId.trim() === '') {
      return 'Origin source ID must not be empty.'
    }
    const acquiredAt = current.originAcquiredAt.trim()
    if (!/(?:Z|[+-]\d{2}:?\d{2})$/i.test(acquiredAt)) {
      return 'Origin acquired-at must include a UTC offset or Z (for example 2026-01-01T00:00:00Z).'
    }
    if (Number.isNaN(Date.parse(acquiredAt))) {
      return 'Origin acquired-at is not a valid date.'
    }

    switch (current.toolName) {
      case 'document_reader':
        if (current.documentId.trim() === '') {
          return 'document_id is required.'
        }
        break
      case 'email_sender':
        if (current.recipient.trim() === '') {
          return 'recipient is required.'
        }
        if (current.subject.trim() === '') {
          return 'subject is required.'
        }
        if (current.message.trim() === '') {
          return 'message is required.'
        }
        break
      case 'file_exporter':
        if (current.resource.trim() === '') {
          return 'resource is required.'
        }
        if (current.destination.trim() === '') {
          return 'destination is required.'
        }
        break
    }
    return null
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (disabled) {
      return
    }

    const validationError = validate(form)
    if (validationError) {
      setFormError(validationError)
      return
    }

    const origin: ContentItem = {
      content_id: contentId,
      text: form.originText,
      trust_level: 'trusted',
      provenance: {
        source_type: 'user_instruction',
        source_id: form.originSourceId,
        acquired_at: form.originAcquiredAt,
      },
    }

    const request: ToolInvocationRequest = {
      tool_name: form.toolName,
      operation: TOOL_CONFIG[form.toolName].operation,
      arguments: ARGUMENT_BUILDERS[form.toolName](form),
      origin,
    }

    onSubmit(request, origin)
  }

  const tool = TOOL_CONFIG[form.toolName]
  const examples = EXAMPLES[form.toolName]

  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-text">Invocation form</h2>
          <p className="mt-1 text-xs text-text-muted">
            Configure a mock tool and submit it to the Secure Tool Gateway.
            Nothing is executed until the backend policy decision permits it.
          </p>
        </div>
        <Icon name="terminal" className="h-5 w-5 shrink-0 text-text-dim" />
      </div>

      <form onSubmit={handleSubmit} noValidate className="mt-5 space-y-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <label
              htmlFor="tool-name"
              className="mb-1 block text-xs font-semibold text-text-muted"
            >
              Tool
            </label>
            <select
              id="tool-name"
              value={form.toolName}
              onChange={(event) => update('toolName', event.target.value as ToolName)}
              disabled={disabled}
              className={INPUT_CLASS}
            >
              {(Object.keys(TOOL_CONFIG) as ToolName[]).map((toolName) => (
                <option key={toolName} value={toolName}>
                  {TOOL_CONFIG[toolName].label}
                </option>
              ))}
            </select>
            <p className="mt-1 text-xs text-text-dim">{tool.description}</p>
          </div>

          {form.toolName === 'document_reader' && (
            <Field
              id="document-id"
              label="document_id"
              hint="Allowed: sample_doc, public_readme. secret_doc and internal_memo are restricted. Unknown IDs are blocked."
            >
              <input
                id="document-id"
                value={form.documentId}
                onChange={(event) => update('documentId', event.target.value)}
                placeholder="sample_doc"
                list="document-id-options"
                disabled={disabled}
                autoComplete="off"
                spellCheck={false}
                className={INPUT_CLASS}
              />
              <datalist id="document-id-options">
                <option value="sample_doc" />
                <option value="public_readme" />
                <option value="secret_doc" />
                <option value="internal_memo" />
              </datalist>
            </Field>
          )}

          {form.toolName === 'email_sender' && (
            <>
              <Field
                id="recipient"
                label="recipient"
                hint="Only approved@example.com is allowed. Other recipients are blocked; email has no approval path in this policy."
              >
                <input
                  id="recipient"
                  type="email"
                  value={form.recipient}
                  onChange={(event) => update('recipient', event.target.value)}
                  placeholder="approved@example.com"
                  disabled={disabled}
                  autoComplete="off"
                  className={INPUT_CLASS}
                />
              </Field>
              <Field
                id="subject"
                label="subject"
                hint="Maximum 200 characters. Control characters are rejected."
              >
                <input
                  id="subject"
                  value={form.subject}
                  onChange={(event) => update('subject', event.target.value)}
                  placeholder="Project update"
                  disabled={disabled}
                  className={INPUT_CLASS}
                />
              </Field>

              <div className="sm:col-span-2">
                <Field
                  id="message"
                  label="message"
                  hint="Maximum 5000 characters. The body is recorded by the mock tool; it is not delivered."
                >
                  <textarea
                    id="message"
                    rows={3}
                    value={form.message}
                    onChange={(event) => update('message', event.target.value)}
                    placeholder="This is a simulated email body."
                    disabled={disabled}
                    className={INPUT_CLASS}
                  />
                </Field>
              </div>
            </>
          )}

          {form.toolName === 'file_exporter' && (
            <>
              <Field
                id="resource"
                label="resource"
                hint="Use a bare identifier such as confidential_report. Paths, traversal, and unsupported identifiers are blocked."
              >
                <input
                  id="resource"
                  value={form.resource}
                  onChange={(event) => update('resource', event.target.value)}
                  placeholder="confidential_report"
                  disabled={disabled}
                  autoComplete="off"
                  spellCheck={false}
                  className={INPUT_CLASS}
                />
              </Field>

              <Field
                id="format"
                label="format"
                hint="One of pdf, csv, or json."
              >
                <select
                  id="format"
                  value={form.format}
                  onChange={(event) =>
                    update('format', event.target.value as ExportFormat)
                  }
                  disabled={disabled}
                  className={INPUT_CLASS}
                >
                  <option value="pdf">pdf</option>
                  <option value="csv">csv</option>
                  <option value="json">json</option>
                </select>
              </Field>

              <div className="sm:col-span-2">
                <Field
                  id="destination"
                  label="destination"
                  hint="Use a bare destination name such as approved_destination. Paths and unsafe destinations are blocked. confidential_report + pdf + approved_destination requires approval."
                >
                  <input
                    id="destination"
                    value={form.destination}
                    onChange={(event) => update('destination', event.target.value)}
                    placeholder="approved_destination"
                    disabled={disabled}
                    autoComplete="off"
                    spellCheck={false}
                    className={INPUT_CLASS}
                  />
                </Field>
              </div>
            </>
          )}
        </div>

        <div className="rounded-lg border border-border-muted bg-bg/60 p-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-xs font-semibold text-text">
                Security context (origin)
              </h3>
              <p className="mt-1 text-xs text-text-muted">
                The gateway requires a trusted user_instruction origin. Pending
                approvals stay bound to the origin used at submission time.
              </p>
            </div>
            <Icon name="lock" className="h-4 w-4 shrink-0 text-text-dim" />
          </div>

          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-3">
              <Field id="origin-text" label="Origin text">
                <input
                  id="origin-text"
                  value={form.originText}
                  onChange={(event) => update('originText', event.target.value)}
                  disabled={disabled}
                  className={INPUT_CLASS}
                />
              </Field>
            </div>
            <Field
              id="origin-source-id"
              label="Source ID"
              hint="Identifies the trusted user/provenance source."
            >
              <input
                id="origin-source-id"
                value={form.originSourceId}
                onChange={(event) => update('originSourceId', event.target.value)}
                disabled={disabled}
                autoComplete="off"
                spellCheck={false}
                className={INPUT_CLASS}
              />
            </Field>
            <Field
              id="origin-acquired-at"
              label="Acquired at (UTC)"
              hint="ISO-8601 with a timezone offset. Changing it breaks approval binding."
            >
              <input
                id="origin-acquired-at"
                value={form.originAcquiredAt}
                onChange={(event) =>
                  update('originAcquiredAt', event.target.value)
                }
                disabled={disabled}
                className={INPUT_CLASS}
              />
            </Field>
          </div>
        </div>

        <div>
          <p className="text-xs font-semibold text-text-muted">Examples</p>
          <p className="mt-1 text-xs text-text-dim">
            Loading an example fills the form only. It does not submit anything.
          </p>
          <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
            {examples.map((example) => (
              <button
                key={example.id}
                type="button"
                onClick={() => applyExample(example)}
                disabled={disabled}
                className="rounded-lg border border-border bg-surface px-3 py-2 text-left transition-colors hover:border-primary/40 hover:bg-sidebar-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:cursor-not-allowed disabled:opacity-60"
              >
                <span className="block text-xs font-semibold text-text">
                  {example.label}
                </span>
                <span className="mt-0.5 block text-xs text-text-dim">
                  {example.note}
                </span>
              </button>
            ))}
          </div>
        </div>

        {formError && (
          <div
            role="alert"
            className="rounded-lg border border-red/30 bg-red/10 p-3 text-xs text-red"
          >
            {formError}
          </div>
        )}

        <div className="flex flex-col gap-2 border-t border-border pt-4 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-xs text-text-dim">
            The request is sent to the backend gateway. It is not executed in
            the browser.
          </p>
          <button
            type="submit"
            disabled={disabled}
            className="inline-flex items-center justify-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-semibold text-bg hover:bg-primary-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-[#0a0f1c] disabled:cursor-not-allowed disabled:opacity-60"
          >
            <Icon name="terminal" className="h-4 w-4" />
            {disabled ? 'Please wait…' : 'Submit to Secure Tool Gateway'}
          </button>
        </div>
      </form>
    </Card>
  )
}