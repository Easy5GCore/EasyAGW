import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Gauge } from 'lucide-react'
import { api } from '@/lib/api'
import type { HAStatus } from '@/lib/types'
import { useStatus } from '@/lib/hooks'
import { fmtDuration } from '@/lib/utils'
import { Callout, ErrorBox, PageHeader, Table, Td, Th, Badge, Card, CardHeader } from '@/components/ui'
import { Fact, FactCard, Loading, roleTone, title } from '@/components/common'
import { Page } from '@/components/layout/AppShell'

export function OverviewPage() {
  const status = useStatus()
  const health = useQuery({ queryKey: ['health'], queryFn: () => api.get<{ ok: boolean; version: string }>('/health'), refetchInterval: 5_000 })
  const sum = useQuery({ queryKey: ['metrics-summary'], queryFn: () => api.get<Record<string, any>>('/metrics/summary'), refetchInterval: 5_000, retry: false })
  const ha = useQuery({ queryKey: ['ha-status'], queryFn: () => api.get<HAStatus>('/ha/status'), refetchInterval: 5_000 })
  const s = status.data
  const m = sum.data
  return (
    <Page>
      <PageHeader icon={<Gauge className="size-4.5" />} title="Overview" description="The gateway node at a glance." />
      <ErrorBox error={status.error} className="mb-4" />
      {!s ? (
        !status.error && <Loading />
      ) : (
        <div className="space-y-4">
          {s.twag_error && <Callout tone="err">{s.twag_error}</Callout>}
          {!s.node.installed && <Callout tone="warn">The kit is not installed on this node: there is no site file.</Callout>}
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            <FactCard title="Health">
              <Fact label="API" value={health.data?.ok ? 'Up' : 'Down'} tone={health.data?.ok ? 'ok' : 'err'} />
              <Fact label="Gateway Daemon" value={s.twag_error ? 'Down' : 'Up'} tone={s.twag_error ? 'err' : 'ok'} />
              {m && <Fact label="STa" value={m.sta.up ? 'Up' : 'Down'} tone={m.sta.up ? 'ok' : 'err'} />}
              {m && <Fact label="S2a Echo" value={m.s2a.echo_up ? 'Up' : 'Down'} tone={m.s2a.echo_up ? 'ok' : 'err'} />}
              {m && <Fact label="Uptime" value={fmtDuration(m.uptime_seconds)} />}
            </FactCard>
            <FactCard title="Role">
              <Fact label="Role" value={title(s.role)} tone={roleTone(s.role)} />
              <Fact label="Paired" value={ha.data?.paired ? 'Yes' : 'No'} tone={ha.data?.paired ? 'ok' : 'neutral'} />
              {ha.data?.paired && <Fact label="Peer Role" value={title(ha.data.status?.peer.role)} tone={roleTone(ha.data.status?.peer.role)} />}
              <Fact label="Floating Address" value={s.floating.address ? `${s.floating.address} ${s.floating.present ? 'Present' : 'Absent'}` : 'Not Set'} tone={s.floating.address ? (s.floating.present ? 'ok' : 'neutral') : 'neutral'} />
              <Link to="/ha" className="text-[13px] text-accent hover:underline">Open High Availability</Link>
            </FactCard>
            <FactCard title="Access">
              <Fact label="Default Mode" value={title(s.access.default_mode)} />
              <Fact label="RadSec" value={s.access.radsec ? 'On' : 'Off'} tone={s.access.radsec ? 'ok' : 'neutral'} />
              <Fact label="Tunnels" value={s.access.tunnels?.enabled ? s.access.tunnels.count : 'Off'} />
              {Object.entries(s.access.active_by_access_mode ?? {}).map(([k, v]) => (
                <Fact key={k} label={`${title(k)} Sessions`} value={v} />
              ))}
            </FactCard>
            <FactCard title="Version">
              <Fact label="API" value={s.api} />
              <Fact label="Daemon" value={s.version ?? 'Unknown'} />
              <Fact label="Kit" value={s.kit.describe || 'Unknown'} />
              <Fact label="Local Changes" value={s.kit.dirty ? 'Yes' : 'No'} tone={s.kit.dirty ? 'err' : 'ok'} />
              <Fact label="Management" value={s.node.management || 'Unknown'} />
            </FactCard>
          </div>
          <Card>
            <CardHeader title="Services" />
            <Table>
              <thead><tr><Th>Unit</Th><Th>State</Th><Th>Enabled</Th></tr></thead>
              <tbody>
                {s.units.map((u) => (
                  <tr key={u.name}>
                    <Td className="mono">{u.name}</Td>
                    <Td><Badge tone={u.active === 'active' ? 'ok' : 'err'}>{title(u.active)} ({u.sub})</Badge></Td>
                    <Td>{title(u.enabled)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Card>
        </div>
      )}
    </Page>
  )
}
