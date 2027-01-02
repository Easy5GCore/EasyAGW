// Shared pieces of this UI: the "Label: Value" status line, role colours, the job panel, the second navbar and
// the table of key/value facts.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { Job } from '@/lib/types'
import { Badge, Callout, Card, CardHeader, Spinner } from '@/components/ui'
import { SideNav, SideNavLabel } from '@/components/layout/SidePanel'
import { cn } from '@/lib/utils'

export type Tone = 'neutral' | 'ok' | 'warn' | 'err' | 'info'

/** Active is green, standby is blue. */
export const roleTone = (role?: string): Tone => (role === 'active' ? 'ok' : role === 'standby' ? 'info' : 'warn')

export const title = (s?: string) => (s ? s.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()) : 'Unknown')

/** Fact is the house status form: "Label: Value", green good, red bad. */
export function Fact({ label, value, tone }: { label: string; value: ReactNode; tone?: Tone }) {
  return (
    <div className="flex min-w-0 items-baseline gap-1.5 text-[13px]">
      <span className="shrink-0 text-fg-muted">{label}:</span>
      {tone ? <Badge tone={tone}>{value}</Badge> : <span className="min-w-0 font-medium break-words">{value}</span>}
    </div>
  )
}

export function FactCard({ title: t, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <Card>
      <CardHeader title={t} actions={actions} />
      <div className="space-y-2 px-4 py-3">{children}</div>
    </Card>
  )
}

export function Loading() {
  return (
    <div className="grid h-40 place-items-center">
      <Spinner />
    </div>
  )
}

/** JobPanel follows one job until it ends. The API may restart under it (upgrade), so errors are retried. */
export function JobPanel({ id, onDone }: { id: string; onDone?: (j: Job) => void }) {
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['job', id],
    queryFn: () => api.get<Job>(`/jobs/${id}`),
    refetchInterval: (s) => (s.state.data?.state === 'done' || s.state.data?.state === 'failed' ? false : 1000),
    retry: 30,
    retryDelay: 2000,
  })
  const j = q.data
  const ended = j?.state === 'done' || j?.state === 'failed'
  const told = useRef('')
  const log = useRef<HTMLPreElement>(null)
  useEffect(() => {
    if (ended && told.current !== id) {
      told.current = id
      void qc.invalidateQueries({ predicate: (x) => x.queryKey[0] !== 'job' && x.queryKey[0] !== 'live' })
      onDone?.(j!)
    }
  }, [ended, id])
  useEffect(() => {
    log.current?.scrollTo(0, log.current.scrollHeight)
  }, [j?.log.length])
  if (!j) return q.error ? <Callout tone="err">{q.error.message}</Callout> : <Loading />
  return (
    <Card>
      <CardHeader title={j.title} actions={<Badge tone={j.state === 'done' ? 'ok' : j.state === 'failed' ? 'err' : 'info'}>{title(j.state)}</Badge>} />
      {j.error && <Callout tone="err" className="m-3">{j.error}</Callout>}
      <pre ref={log} className="mono max-h-72 overflow-auto px-4 py-3 text-[12px] whitespace-pre-wrap">
        {j.log.join('\n') || 'No output yet.'}
      </pre>
    </Card>
  )
}

export interface Section { id: string; label: string; content: ReactNode }

/** SectionLayout puts a page's sections in a second, resizable and collapsible navbar (no top tab strip).
 * Uncontrolled by default (it remembers the section in ?section=); pass current+onSelect to control it, so a page
 * can move between sections itself (e.g. a single node's "make a pair" jumping to Pairing). */
export function SectionLayout({ id, sections, header, footer, current, onSelect }: { id: string; sections: Section[]; header: ReactNode; footer?: ReactNode; current?: string; onSelect?: (id: string) => void }) {
  const [sel, setSel] = useState(() => new URLSearchParams(location.search).get('section') ?? '')
  const active = current ?? sel
  const cur = sections.find((s) => s.id === active) ?? sections[0]
  const pick = (s: string) => {
    if (onSelect) onSelect(s)
    else setSel(s)
    const u = new URL(location.href)
    u.searchParams.set('section', s)
    history.replaceState(history.state, '', u)
  }
  return (
    <div className="flex h-full min-h-0">
      <SideNav id={id} title="Sections" label="section list" min={160} defaultWidth={200} className="border-r border-line bg-surface">
        <div className="space-y-0.5 p-1.5">
          {sections.map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => pick(s.id)}
              aria-current={s.id === cur?.id ? 'page' : undefined}
              className={cn('flex w-full rounded-md px-2.5 py-1.5 text-left text-sm', s.id === cur?.id ? 'bg-accent-soft font-medium text-accent' : 'text-fg-muted hover:bg-surface-3 hover:text-fg')}
            >
              <SideNavLabel name={s.label} />
            </button>
          ))}
        </div>
      </SideNav>
      <div className="flex min-w-0 flex-1 flex-col overflow-y-auto">
        <div className="flex-1 px-4 pt-5 sm:px-6 lg:px-8">
          {header}
          <div className="space-y-4 pb-5">{cur?.content}</div>
        </div>
        {footer}
      </div>
    </div>
  )
}
