import * as React from 'react'
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'

export interface RouteObject {
  path: string
  element: React.ReactNode
}

interface RouterContextType {
  pathname: string
  navigate: (to: string, replace?: boolean) => void
}

const RouterContext = createContext<RouterContextType | null>(null)

export function useNavigate() {
  const ctx = useContext(RouterContext)
  if (!ctx) {
    throw new Error('useNavigate must be used within a <Router>')
  }
  return ctx.navigate
}

export function useLocation() {
  const ctx = useContext(RouterContext)
  if (!ctx) {
    throw new Error('useLocation must be used within a <Router>')
  }
  return { pathname: ctx.pathname }
}

export function useRouteMatch(routePath: string) {
  const { pathname } = useLocation()
  return matchPath(pathname, routePath)
}

function matchPath(pathname: string, routePath: string): boolean {
  const p = pathname === '/' ? '' : pathname.replace(/\/+$/, '')
  const r = routePath === '/' ? '' : routePath.replace(/\/+$/, '')
  if (r === '') {
    return p === ''
  }
  return p === r || p.startsWith(`${r}/`)
}

function currentPathname(basename: string): string {
  let path = window.location.pathname
  if (basename && basename !== '/' && path.startsWith(basename)) {
    path = path.slice(basename.length) || '/'
  }
  return path.replace(/\/+$/, '') || '/'
}

function resolvePath(to: string, basename: string): string {
  if (!to.startsWith('/')) {
    return window.location.pathname
  }
  return basename === '/' ? to : `${basename.replace(/\/+$/, '')}${to}`
}

export interface RouterProps {
  basename?: string
  children: React.ReactNode
}

export function Router({ basename = '/', children }: RouterProps) {
  const [pathname, setPathname] = useState(() => currentPathname(basename))

  const navigate = useCallback(
    (to: string, replace = false) => {
      const next = resolvePath(to, basename)
      if (replace) {
        window.history.replaceState(null, '', next)
      } else {
        window.history.pushState(null, '', next)
      }
      setPathname(next)
    },
    [basename]
  )

  useEffect(() => {
    const onPopState = () => setPathname(currentPathname(basename))
    window.addEventListener('popstate', onPopState)
    return () => {
      window.removeEventListener('popstate', onPopState)
    }
  }, [basename])

  const value = useMemo(() => ({ pathname, navigate }), [pathname, navigate])

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
}

export interface LinkProps extends Omit<React.AnchorHTMLAttributes<HTMLAnchorElement>, 'href' | 'onClick'> {
  to: string
}

export function Link({ to, children, ...rest }: LinkProps) {
  const navigate = useNavigate()

  const handleClick = useCallback(
    (event: React.MouseEvent<HTMLAnchorElement>) => {
      if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
        return
      }
      event.preventDefault()
      navigate(to)
    },
    [navigate, to]
  )

  return <a href={to} onClick={handleClick} {...rest}>
    {children}
  </a>
}

export function Route({ path, element }: RouteObject) {
  void path
  void element
  return null
}

export interface RoutesProps {
  children: React.ReactNode
}

export function Routes({ children }: RoutesProps) {
  const { pathname } = useLocation()

  const routes: RouteObject[] = []
  for (const child of React.Children.toArray(children)) {
    if (React.isValidElement(child) && child.type === Route) {
      routes.push({ path: child.props.path as string, element: child.props.element })
    }
  }

  const match = routes.find((route) => matchPath(pathname, route.path))
  if (!match) {
    return <div className="p-5 text-text">Not found</div>
  }
  return <>{match.element}</>
}
