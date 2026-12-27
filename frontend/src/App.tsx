import { useEffect, useState } from 'react'
import { checkBackendHealth } from './services/api'
import type { HealthResponse } from './types'
import './App.css'

type ConnectionStatus = 'idle' | 'loading' | 'connected' | 'disconnected'

const SERVICE_NAME = 'PromptFence'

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
    <main className="app">
      <header className="app-header">
        <h1>{SERVICE_NAME}</h1>
        <p className="tagline">
          Runtime security gateway for tool-using AI agents
        </p>
      </header>

      <section className="card status-card">
        <h2>Backend connection</h2>
        <div className={`indicator ${status}`}>
          <span className="dot" aria-hidden="true" />
          {label}
        </div>

        {status === 'connected' && health ? (
          <div className="health-details">
            <dl>
              <dt>Status</dt>
              <dd>{health.status}</dd>
              <dt>Service</dt>
              <dd>{health.service}</dd>
              <dt>Version</dt>
              <dd>{health.version}</dd>
            </dl>
          </div>
        ) : null}

        {error && status !== 'loading' ? (
          <p className="error-message">
            Could not reach the backend: {error}
          </p>
        ) : null}
      </section>
    </main>
  )
}