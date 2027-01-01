import { lazy, Suspense, type ReactNode } from 'react'
import { createRootRoute, createRoute, createRouter, Outlet, redirect } from '@tanstack/react-router'
import type { QueryClient } from '@tanstack/react-query'
import { AppShell } from '@/components/layout/AppShell'
import { Loading } from '@/components/common'
import { fetchMe, meKey } from '@/lib/auth'
import { base, embed } from '@/lib/env'
import { postToParent } from '@/lib/embed'
import { LoginPage } from '@/routes/login'
import { OverviewPage } from '@/routes/overview'
import { SessionsPage } from '@/routes/sessions'
import { SettingsPage } from '@/routes/settings'
import { HAPage } from '@/routes/ha'
import { ServicesPage } from '@/routes/services'
import { LogsPage } from '@/routes/logs'
import { JobsPage } from '@/routes/jobs'
import { MetricsPage } from '@/routes/metrics'
import { BackupsPage } from '@/routes/backups'
import { UpgradePage } from '@/routes/upgrade'
import { CertificatesPage } from '@/routes/certificates'
import { OwnerPage } from '@/routes/owner'
import { AccountPage } from '@/routes/account'
import { UsersPage } from '@/routes/users'

// The text editor pages pull in Monaco; load them on demand.
const FilesPage = lazy(() => import('@/routes/files').then((m) => ({ default: m.FilesPage })))
const ConfigPage = lazy(() => import('@/routes/config').then((m) => ({ default: m.ConfigPage })))

export function makeRouter(qc: QueryClient) {
  const root = createRootRoute({ component: () => <Outlet /> })
  const login = createRoute({ getParentRoute: () => root, path: '/login', component: LoginPage })
  const app = createRoute({
    getParentRoute: () => root,
    id: 'app',
    beforeLoad: async ({ location }) => {
      const me = await qc.fetchQuery({ queryKey: meKey, queryFn: fetchMe, staleTime: 30_000 })
      if (me) {
        // A session still on its initial password is sent to change it first.
        if (me.via === 'session' && me.must_change && !location.pathname.endsWith('/account')) {
          throw redirect({ href: `${base}/account` })
        }
        return
      }
      if (embed) postToParent({ type: 'auth' })
      throw redirect({ href: `${base}/login?next=${encodeURIComponent(location.pathname)}` })
    },
    component: () => (
      <AppShell>
        <Suspense fallback={<Loading />}>
          <Outlet />
        </Suspense>
      </AppShell>
    ),
  })
  const route = <P extends string>(path: P, component: () => ReactNode) => createRoute({ getParentRoute: () => app, path, component })
  const tree = root.addChildren([
    login,
    app.addChildren([
      route('/', OverviewPage),
      route('/sessions', SessionsPage),
      route('/config', () => <ConfigPage />),
      route('/settings', SettingsPage),
      route('/ha', HAPage),
      route('/services', ServicesPage),
      route('/logs', LogsPage),
      route('/jobs', JobsPage),
      route('/metrics', MetricsPage),
      route('/files', () => <FilesPage />),
      route('/backups', BackupsPage),
      route('/upgrade', UpgradePage),
      route('/certificates', CertificatesPage),
      route('/owner', OwnerPage),
      route('/users', UsersPage),
      route('/account', AccountPage),
    ]),
  ])
  return createRouter({ routeTree: tree, basepath: base || undefined, defaultPreload: 'intent' })
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof makeRouter>
  }
}
