// Live counters of GET /metrics/summary. The node keeps no history: the charts hold what this page has seen.
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { LineChart } from 'lucide-react'
import { api } from '@/lib/api'
import { Card, CardHeader, ErrorBox, PageHeader, Button } from '@/components/ui'
import { Fact, FactCard, Loading, title } from '@/components/common'
import { Page } from '@/components/layout/AppShell'
import { fmtBytes, fmtDuration } from '@/lib/utils'

type Summary = Record<string, any>
interface Sample { t: number; sessions: number; attach: number; bytes: number; packets: number }

const total = (m?: Record<string, number>) => Object.values(m ?? {}).reduce((a, b) => a + b, 0)

function Spark({ label, values, format }: { label: string; values: number[]; format: (v: number) => string }) {
  const max = Math.max(1, ...values)
  const pts = values.map((v, i) => `${(i / Math.max(1, values.length - 1)) * 300},${58 - (v / max) * 54}`).join(' ')
  return (
    <Card>
      <CardHeader title={`${label}: ${values.length ? format(values[values.length - 1]) : 'Collecting'}`} />
      <div className="p-3">
        <svg viewBox="0 0 300 60" preserveAspectRatio="none" className="h-20 w-full" role="img" aria-label={`${label} over time`}>
          <polyline points={pts} fill="none" stroke="var(--accent)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
        </svg>
        <div className="text-[11px] text-fg-subtle">Peak: {format(max)}</div>
      </div>
    </Card>
  )
}

export function MetricsPage() {
  const q = useQuery({ queryKey: ['metrics-summary'], queryFn: () => api.get<Summary>('/metrics/summary'), refetchInterval: 3_000, retry: false })
  const node = useQuery({ queryKey: ['metrics-node'], queryFn: () => api.text('/metrics/node'), refetchInterval: 5_000, retry: false })
  const [hist, setHist] = useState<Sample[]>([])
  const [raw, setRaw] = useState<'' | '/metrics' | '/metrics/node'>('')
  const rawQ = useQuery({ queryKey: ['metrics-raw', raw], queryFn: () => api.text(raw), enabled: !!raw, refetchInterval: 5_000, retry: false })
  const m = q.data
  useEffect(() => {
    if (!m) return
    const s: Sample = { t: q.dataUpdatedAt, sessions: total(m.sessions.by_state), attach: m.attach.success ?? 0, bytes: total(m.gtp0.bytes), packets: total(m.gtp0.packets) }
    setHist((h) => [...h.slice(-119), s])
  }, [q.dataUpdatedAt])
  const rate = (k: 'attach' | 'bytes' | 'packets') => hist.slice(1).map((s, i) => Math.max(0, (s[k] - hist[i][k]) / Math.max(1, (s.t - hist[i].t) / 1000)))
  const gauge = (name: string) => {
    const line = node.data?.split('\n').find((l) => l.startsWith(name + ' ') || l.startsWith(name + '{'))
    return line ? Number(line.slice(line.lastIndexOf(' ') + 1)) : undefined
  }
  const boot = gauge('node_boot_time_seconds')
  const memAll = gauge('node_memory_MemTotal_bytes')
  const memFree = gauge('node_memory_MemAvailable_bytes')
  const counters = (label: string, data?: Record<string, unknown>) => (
    <FactCard title={label}>
      {Object.entries(data ?? {}).length === 0 && <p className="text-sm text-fg-muted">No samples.</p>}
      {Object.entries(data ?? {}).map(([k, v]) => (
        <Fact key={k} label={title(k)} value={typeof v === 'object' ? JSON.stringify(v) : String(v)} />
      ))}
    </FactCard>
  )
  return (
    <Page>
      <PageHeader icon={<LineChart className="size-4.5" />} title="Metrics" description="Counters since the daemon started; rates from what this page has seen." />
      <ErrorBox error={q.error} className="mb-4" />
      {!m && !q.error && <Loading />}
      <div className="space-y-4">
        {m && (
          <>
            <div className="grid gap-4 md:grid-cols-2">
              <Spark label="Sessions" values={hist.map((h) => h.sessions)} format={(v) => String(Math.round(v))} />
              <Spark label="Attaches Per Second" values={rate('attach')} format={(v) => v.toFixed(2)} />
              <Spark label="GTP Throughput" values={rate('bytes')} format={(v) => `${fmtBytes(Math.round(v))}/s`} />
              <Spark label="GTP Packets Per Second" values={rate('packets')} format={(v) => v.toFixed(0)} />
            </div>
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {counters('Attach', m.attach)}
              {counters('EAP', m.eap)}
              {counters('STa', m.sta)}
              {counters('S2a', m.s2a)}
              {counters('Detach By Reason', m.detach.by_reason)}
              {counters('DHCP', m.dhcp)}
              {counters('Auth Cache', m.auth_cache)}
              {counters('Disconnect And CoA', m.dm)}
              {counters('RADIUS Dropped', m.radius.dropped)}
            </div>
          </>
        )}
        <FactCard title="Host">
          {node.error && <p className="text-sm text-err">{node.error.message}</p>}
          <Fact label="Load (1 Min)" value={gauge('node_load1') ?? 'Unknown'} />
          <Fact label="Memory Available" value={memAll && memFree !== undefined ? `${fmtBytes(memFree)} of ${fmtBytes(memAll)}` : 'Unknown'} />
          <Fact label="Host Uptime" value={boot ? fmtDuration(Date.now() / 1000 - boot) : 'Unknown'} />
        </FactCard>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => setRaw(raw === '/metrics' ? '' : '/metrics')}>Raw Gateway Metrics</Button>
          <Button variant="outline" size="sm" onClick={() => setRaw(raw === '/metrics/node' ? '' : '/metrics/node')}>Raw Host Metrics</Button>
        </div>
        {raw && (
          <Card>
            <ErrorBox error={rawQ.error} className="m-3" />
            <pre className="mono max-h-96 overflow-auto p-3 text-[12px]">{rawQ.data}</pre>
          </Card>
        )}
      </div>
    </Page>
  )
}
