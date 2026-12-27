import { useEffect, useState } from 'react'
import { checkBackendHealth } from './services/api'
import type { HealthResponse } from './types'
import './App.css'

type ConnectionStatus = 'idle' | 'loading' | 'connected' | 'disconnected'


const indicatorStyles: Record<ConnectionStatus, string> = {
  loading: 'bg-amber-100 text-amber-800 border-amber-400',
  connected: 'bg-green-100 text-green-800 border-green-300',
  disconnected: 'bg-red-100 text-red-800 border-red-200',
  idle: 'bg-gray-200 text-gray-700 border-gray-300',
}

const dotStyles: Record<ConnectionStatus, string> = {
  loading: 'bg-amber-500 shadow-[0_0_0_4px_rgba(245,158,11,0.2)]',
  connected: 'bg-green-500 shadow-[0_0_0_4px_rgba(34,197,94,0.2)]',
  disconnected: 'bg-red-500 shadow-[0_0_0_4px_rgba(239,68,68,0.2)]',
  idle: 'bg-gray-400',
}

export default function App() {
  const [status, setStatus] = useState<ConnectionStatus>('idle')
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false

    const load = async () => {
      setStatus('loading')
      setError(null)
      try {
        const data = await checkBackendHealth()
        if (!cancelled) {
          setStatus('connected')
          setHealth(data)
        }
      } catch (err) {
        if (!cancelled) {
          setStatus('disconnected')
          setHealth(null)
          setError(
            err instanceof Error
              ? err.message
              : 'Failed to connect to the backend.',
          )
        }
      }
    }

    load()

    return () => {
      cancelled = true
    }
  }, [])

  const label =
    status === 'loading'
      ? 'Connecting…'
      : status === 'connected'
        ? 'Connected'
        : status === 'disconnected'
          ? 'Disconnected'
          : 'Idle'

  return (
    <main className="flex min-h-screen flex-col items-center px-5 py-10">
      <header className="mb-8 text-center">
        <h1 className="mb-2 text-2xl font-bold tracking-tight">PromptFence</h1>
        <p className="text-sm text-gray-500">
          Runtime security gateway for tool-using AI agents
        </p>
      </header>

      <section className="w-full max-w-md rounded-xl border border-gray-200 bg-white p-6 shadow-sm">
        <h2 className="mb-4 text-lg font-semibold">Backend connection</h2>
        <div
          className={`inline-flex w-fit items-center gap-2.5 rounded-full border px-3.5 py-2 text-sm font-semibold ${indicatorStyles[status]}`}
        >
          <span
            className={`h-2 w-2 rounded-full ${dotStyles[status]}`}
            aria-hidden="true"
          />
          {label}
        </div>

        {status === 'connected' && health ? (
          <div className="mt-4 border-t border-gray-200 pt-4">
            <dl className="grid grid-cols-[1fr_2fr] gap-x-4 gap-y-1.5 text-sm">
              <dt className="font-semibold text-gray-500">Status</dt>
              <dd className="m-0 text-gray-900">{health.status}</dd>
              <dt className="font-semibold text-gray-500">Service</dt>
              <dd className="m-0 text-gray-900">{health.service}</dd>
              <dt className="font-semibold text-gray-500">Version</dt>
              <dd className="m-0 text-gray-900">{health.version}</dd>
            </dl>
          </div>
        ) : null}

        {error && status !== 'loading' ? (
          <p className="mt-3 rounded-lg border border-red-200 bg-red-100 px-3 py-2.5 text-sm text-red-800">
            Could not reach the backend: {error}
          </p>
        ) : null}
      </section>
    </main>
  )
}
