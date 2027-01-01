import { useEffect, useState, type ReactNode } from 'react'
import { Link, useRouterState } from '@tanstack/react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Activity, Archive, ArrowUpCircle, ChevronDown, FileCog, Gauge, History, KeyRound, LineChart, Link2, ListChecks, LogOut,
  Menu as MenuIcon, Moon, ScrollText, Server, Settings2, ShieldCheck, SlidersHorizontal, Sun, Wifi, X,
} from 'lucide-react'
import { api } from '@/lib/api'
import { useLogout, useMe } from '@/lib/auth'
import { useTheme } from '@/lib/theme'
import { embed, withBase } from '@/lib/env'
import { useEmbedBridge } from '@/lib/embed'
import { useNow, useStatus } from '@/lib/hooks'
import { cn } from '@/lib/utils'
import { Badge, Button, Callout, ErrorBox } from '@/components/ui'
import { roleTone, title } from '@/components/common'
import navShared from '@/lib/nav.shared.json' with { type: 'json' }

const icons: Record<string, ReactNode> = {
  Gauge: <Gauge className="size-4" />,
  Wifi: <Wifi className="size-4" />,
  SlidersHorizontal: <SlidersHorizontal className="size-4" />,
  Settings2: <Settings2 className="size-4" />,
  LineChart: <LineChart className="size-4" />,
  ScrollText: <ScrollText className="size-4" />,
  ListChecks: <ListChecks className="size-4" />,
  Link2: <Link2 className="size-4" />,
  Server: <Server className="size-4" />,
  FileCog: <FileCog className="size-4" />,
  Archive: <Archive className="size-4" />,
  ArrowUpCircle: <ArrowUpCircle className="size-4" />,
  ShieldCheck: <ShieldCheck className="size-4" />,
  KeyRound: <KeyRound className="size-4" />,
}

export function Logo({ onDark = false, large = false }: { onDark?: boolean; large?: boolean }) {
  const mark = large ? 'size-12' : 'size-8'
  const word = cn('w-auto', large ? 'h-10' : 'h-7')
  return (
    <span className="inline-flex items-center gap-2">
      <img src={withBase('/logo.svg')} alt="" className={cn('shrink-0', mark)} />
      {onDark ? (
        <img src={withBase('/wordmark.svg')} alt="EasyAGW" className={word} />
      ) : (
        <>
          <img src={withBase('/wordmark.svg')} alt="EasyAGW" className={cn('hidden dark:block', word)} />
          <img src={withBase('/wordmark-light.svg')} alt="EasyAGW" className={cn('dark:hidden', word)} />
        </>
      )}
    </span>
  )
}

export function ThemeToggle() {
  const [theme, toggle] = useTheme()
  return (
    <button type="button" onClick={toggle} title={theme === 'dark' ? 'Light theme' : 'Dark theme'} aria-label="Switch theme" className="inline-flex size-8 items-center justify-center rounded-md text-fg-muted hover:bg-surface-3 hover:text-fg">
      {theme === 'dark' ? <Sun className="size-4" aria-hidden /> : <Moon className="size-4" aria-hidden />}
    </button>
  )
}

const navClasses = (active: boolean) =>
  cn('flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors', active ? 'bg-sidebar-active font-medium text-white' : 'hover:bg-sidebar-active/60 hover:text-white')

const collapsedKey = 'easyagw.nav.collapsed'

function useCollapsed() {
  const [set, setSet] = useState<Set<string>>(() => {
    try {
      return new Set((JSON.parse(localStorage.getItem(collapsedKey) ?? '[]') as unknown[]).map(String))
    } catch {
      return new Set()
    }
  })
  const toggle = (k: string) =>
    setSet((prev) => {
      const next = new Set(prev)
      if (!next.delete(k)) next.add(k)
      try {
        localStorage.setItem(collapsedKey, JSON.stringify([...next]))
      } catch {
        /* private mode */
      }
      return next
    })
  return [set, toggle] as const
}

/** The confirm window of a network change, on every page: unconfirmed, the node puts the old settings back. */
function PendingBanner({ deadline }: { deadline: string }) {
  const qc = useQueryClient()
  const now = useNow()
  const done = () => void qc.invalidateQueries()
  const confirm = useMutation({ mutationFn: () => api.post('/settings/confirm'), onSuccess: done })
  const revert = useMutation({ mutationFn: () => api.post('/settings/revert'), onSuccess: done })
  const left = Math.max(0, Math.round((Date.parse(deadline) - now) / 1000))
  return (
    <div className="border-b border-line p-3">
      <Callout tone="warn" title={`Network Change: Confirm Within ${left} s`}>
        The previous settings come back if you do not confirm. Confirm only if this page still works.
        <div className="mt-2 flex gap-2">
          <Button variant="primary" size="sm" loading={confirm.isPending} onClick={() => confirm.mutate()}>Confirm</Button>
          <Button variant="outline" size="sm" loading={revert.isPending} onClick={() => revert.mutate()}>Revert Now</Button>
        </div>
        <ErrorBox error={confirm.error ?? revert.error} className="mt-2" />
      </Callout>
    </div>
  )
}

export function AppShell({ children }: { children: ReactNode }) {
  const { data: me } = useMe()
  const logout = useLogout()
  const path = useRouterState({ select: (s) => s.location.pathname })
  const [collapsed, toggle] = useCollapsed()
  const [mobile, setMobile] = useState(false)
  const status = useStatus()
  const st = status.data
  useEffect(() => setMobile(false), [path])
  useEmbedBridge()
  const isActive = (to: string, exact?: boolean) => (exact ? path === to : path === to || path.startsWith(to + '/'))

  const banners = (
    <>
      {st?.pending && <PendingBanner deadline={st.pending.deadline} />}
      {me?.manager_name && !embed && (
        <div className="border-b border-line px-4 py-2 text-[13px] text-fg-muted">
          Managed By: <span className="font-medium text-fg">{me.manager_name}</span>
          {me.manager_url && /^https?:\/\//.test(me.manager_url) && (
            <a className="ml-2 text-accent hover:underline" href={me.manager_url} target="_blank" rel="noreferrer">Open EasyManager</a>
          )}
          <span className="ml-2">Changes made here can be overwritten by EasyManager.</span>
        </div>
      )}
    </>
  )

  // Embedded in EasyManager's console: only the page.
  if (embed) {
    return (
      <main id="main" className="flex h-full min-h-0 flex-col">
        {banners}
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </main>
    )
  }

  const sidebar = (
    <nav aria-label="Main" className="flex h-full flex-col bg-sidebar text-sidebar-fg">
      <div className="flex h-14 shrink-0 items-center justify-between px-4 text-white">
        <Link to="/" aria-label="EasyAGW overview"><Logo onDark /></Link>
        <button type="button" className="rounded p-1 lg:hidden" onClick={() => setMobile(false)} aria-label="Close menu"><X className="size-5" aria-hidden /></button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-2 py-2">
        {navShared.sections.map((sec) => {
          const heading = 'title' in sec ? (sec.title as string) : ''
          const open = !heading || !collapsed.has(sec.id) || sec.items.some((i) => isActive(i.path))
          return (
            <div key={sec.id} className={heading ? 'mt-3' : ''}>
              {heading && (
                <button type="button" onClick={() => toggle(sec.id)} aria-expanded={open} className="mb-1 flex w-full items-center gap-1 rounded px-3 py-0.5 text-[11px] font-semibold tracking-wide text-sidebar-fg/60 uppercase hover:text-sidebar-fg">
                  <span className="flex-1 text-left">{heading}</span>
                  <ChevronDown className={cn('size-3 transition-transform', !open && '-rotate-90')} aria-hidden />
                </button>
              )}
              {open && (
                <div className="space-y-0.5">
                  {sec.items.map((i) => (
                    <Link key={i.path} to={i.path} className={navClasses(isActive(i.path, 'exact' in i && Boolean(i.exact)))}>
                      <span className="shrink-0">{icons[i.icon] ?? <FileCog className="size-4" />}</span>
                      <span className="truncate">{i.label}</span>
                    </Link>
                  ))}
                </div>
              )}
            </div>
          )
        })}
      </div>
      <div className="border-t border-white/10 px-2 py-2">
        <button type="button" onClick={logout} className="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm hover:bg-sidebar-active/60 hover:text-white">
          <LogOut className="size-4" aria-hidden /> Sign out
        </button>
        {st?.api && <p className="mono truncate px-3 pt-1.5 text-[11px] text-sidebar-fg/50">{st.api}</p>}
      </div>
    </nav>
  )

  return (
    <div className="flex h-full">
      <aside className="hidden w-60 shrink-0 lg:block">{sidebar}</aside>
      {mobile && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/50" onClick={() => setMobile(false)} aria-hidden />
          <aside className="relative h-full w-64 shadow-xl">{sidebar}</aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line bg-surface px-4">
          <button type="button" className="rounded-md p-1.5 text-fg-muted hover:bg-surface-3 lg:hidden" onClick={() => setMobile(true)} aria-label="Open menu"><MenuIcon className="size-5" aria-hidden /></button>
          <div className="flex min-w-0 items-center gap-2.5 text-sm">
            <Activity className="size-4 shrink-0 text-fg-subtle" />
            <span className="truncate font-medium text-fg">{st?.node.name || window.location.hostname}</span>
            {st?.node.letter && <span className="text-fg-muted">Node {st.node.letter.toUpperCase()}</span>}
            {st && <Badge tone={roleTone(st.role)}>Role: {title(st.role)}</Badge>}
            {st?.twag_error && <Badge tone="err">Gateway: Down</Badge>}
            {status.error && <Badge tone="err">API: Unreachable</Badge>}
          </div>
          <div className="flex-1" />
          <Link to="/jobs" className="inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-sm text-fg-muted hover:bg-surface-3 hover:text-fg">
            <History className="size-4" aria-hidden /> History
          </Link>
          <ThemeToggle />
        </header>
        {banners}
        <main id="main" className="min-h-0 flex-1 overflow-y-auto">{children}</main>
      </div>
    </div>
  )
}

export function Page({ children, wide }: { children: ReactNode; wide?: boolean }) {
  return <div className={cn('mx-auto px-4 py-5 sm:px-6 lg:px-8', wide ? 'max-w-none' : 'max-w-[1440px]')}>{children}</div>
}
