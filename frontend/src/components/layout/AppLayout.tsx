import { createContext, useCallback, useContext, useMemo, useState } from 'react'

import Sidebar from './Sidebar'

interface SidebarContextType {
  isOpen: boolean
  toggle: () => void
}

const SidebarContext = createContext<SidebarContextType | null>(null)

export function useSidebar() {
  const ctx = useContext(SidebarContext)
  if (!ctx) {
    throw new Error('useSidebar must be used within an <AppLayout>')
  }
  return ctx
}

interface AppLayoutProps {
  children: React.ReactNode
}

export default function AppLayout({ children }: AppLayoutProps) {
  const [isOpen, setIsOpen] = useState(false)

  const toggle = useCallback(() => {
    setIsOpen((current) => !current)
  }, [])

  const value = useMemo<SidebarContextType>(() => ({ isOpen, toggle }), [isOpen, toggle])

  return (
    <SidebarContext.Provider value={value}>
      <div className="min-h-screen bg-bg text-text flex flex-col sm:flex-row">
        {isOpen && (
          <div
            className="fixed inset-0 z-10 bg-black/40 sm:hidden"
            aria-hidden="true"
            onClick={toggle}
          />
        )}
        <Sidebar isOpen={isOpen} />
        <main className="flex-1 min-w-0 sm:flex-1 max-w-6xl mx-auto px-5 py-6 lg:px-6">{children}</main>
      </div>
    </SidebarContext.Provider>
  )
}
