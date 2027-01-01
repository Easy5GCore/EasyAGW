import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Wifi } from 'lucide-react'
import { toast } from 'sonner'
import { api, errorMessage } from '@/lib/api'
import type { AP, GwEvent, Session, Sessions, Tunnel } from '@/lib/types'
import { Badge, Button, Card, CardHeader, Confirm, Empty, ErrorBox, Input, PageHeader, Table, Td, Th } from '@/components/ui'
import { Loading, SectionLayout, title } from '@/components/common'
import { fmtBytes, fmtDuration, fmtTime } from '@/lib/utils'

function List<T>({ name, head, rows, row, error, loading, extra }: { name: string; head: string[]; rows: T[] | undefined; row: (r: T, i: number) => React.ReactNode; error: unknown; loading: boolean; extra?: React.ReactNode }) {
  return (
    <Card>
      <CardHeader title={`${name}: ${rows?.length ?? 0}`} actions={extra} />
      <ErrorBox error={error} className="m-3" />
      {loading ? <Loading /> : rows?.length ? (
        <Table>
          <thead><tr>{head.map((h) => <Th key={h}>{h}</Th>)}</tr></thead>
          <tbody>{rows.map(row)}</tbody>
        </Table>
      ) : (
        <p className="p-4 text-sm text-fg-muted">Nothing to show.</p>
      )}
    </Card>
  )
}

function SessionList() {
  const qc = useQueryClient()
  const [find, setFind] = useState('')
  const [act, setAct] = useState<{ s: Session; kind: 'release' | 'disconnect' } | null>(null)
  const q = useQuery({ queryKey: ['sessions', find], queryFn: () => api.get<Sessions>(`/twag/sessions?limit=200${find ? `&q=${encodeURIComponent(find)}` : ''}`), refetchInterval: 3_000, retry: false })
  const run = useMutation({
    mutationFn: ({ s, kind }: { s: Session; kind: 'release' | 'disconnect' }) => api.post(`/twag/sessions/${encodeURIComponent(kind === 'release' ? s.imsi! : s.mac!)}/${kind}`),
    onSuccess: () => {
      setAct(null)
      void qc.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (e) => toast.error(errorMessage(e)),
  })
  return (
    <>
      <List
        name="Sessions"
        head={['IMSI', 'MAC', 'IP', 'SSID', 'AP', 'Access', 'State', 'Age', 'In / Out', 'Actions']}
        rows={q.data?.sessions}
        error={q.error}
        loading={q.isLoading}
        extra={<Input className="w-56" placeholder="Search" aria-label="Search sessions" value={find} onChange={(e) => setFind(e.target.value)} />}
        row={(s) => (
          <tr key={s.id}>
            <Td className="mono">{s.imsi}</Td>
            <Td className="mono">{s.mac}</Td>
            <Td className="mono">{s.ip}</Td>
            <Td>{s.ssid}</Td>
            <Td>{s.ap || s.nas_ip}</Td>
            <Td>{title(s.access_mode)}</Td>
            <Td><Badge tone={s.state.toLowerCase() === 'active' ? 'ok' : 'neutral'}>{title(s.state)}</Badge></Td>
            <Td>{fmtDuration(s.age_seconds)}</Td>
            <Td className="whitespace-nowrap">{fmtBytes(s.bytes_in)} / {fmtBytes(s.bytes_out)}</Td>
            <Td className="whitespace-nowrap">
              {s.imsi && <Button size="sm" variant="ghost" onClick={() => setAct({ s, kind: 'release' })}>Release</Button>}
              {s.mac && <Button size="sm" variant="ghost" onClick={() => setAct({ s, kind: 'disconnect' })}>Disconnect</Button>}
            </Td>
          </tr>
        )}
      />
      <Confirm open={!!act} onOpenChange={(v) => !v && setAct(null)} danger title={`${title(act?.kind)} This Session?`} confirmLabel={title(act?.kind)} loading={run.isPending} onConfirm={() => act && run.mutate(act)}>
        The S2a session is deleted, the auth cache entry is removed and the access point is told to disconnect {act?.s.imsi || act?.s.mac}.
      </Confirm>
    </>
  )
}

function APList() {
  const q = useQuery({ queryKey: ['aps'], queryFn: () => api.get<AP[] | { aps: AP[] }>('/twag/aps'), refetchInterval: 5_000, retry: false })
  const rows = Array.isArray(q.data) ? q.data : q.data?.aps
  return (
    <List
      name="Access Points"
      head={['Source IP', 'Group', 'NAS Identifier', 'SSID', 'Sessions', 'Auth OK', 'Auth Failed', 'Last Seen']}
      rows={rows}
      error={q.error}
      loading={q.isLoading}
      row={(a) => (
        <tr key={a.source_ip}>
          <Td className="mono">{a.source_ip}</Td>
          <Td>{a.name}</Td>
          <Td>{a.nas_identifier}</Td>
          <Td>{a.ssid}</Td>
          <Td>{a.sessions}</Td>
          <Td className="text-ok">{a.auth_ok}</Td>
          <Td className={a.auth_fail ? 'text-err' : ''}>{a.auth_fail}</Td>
          <Td>{fmtTime(a.last_seen)}</Td>
        </tr>
      )}
    />
  )
}

function TunnelList() {
  const q = useQuery({ queryKey: ['tunnels'], queryFn: () => api.get<{ enabled: boolean; tunnels: Tunnel[] }>('/twag/tunnels'), refetchInterval: 5_000, retry: false })
  if (q.data && !q.data.enabled) return <Empty title="Tunnel Terminator: Off" />
  return (
    <List
      name="Tunnels"
      head={['AP Address', 'Interface', 'Sessions', 'Received', 'Sent', 'Idle', 'Last Seen']}
      rows={q.data?.tunnels}
      error={q.error}
      loading={q.isLoading}
      row={(t) => (
        <tr key={t.ap_address}>
          <Td className="mono">{t.ap_address}</Td>
          <Td className="mono">{t.interface}</Td>
          <Td>{t.sessions}</Td>
          <Td>{fmtBytes(t.rx_bytes)}</Td>
          <Td>{fmtBytes(t.tx_bytes)}</Td>
          <Td>{fmtDuration(t.idle_seconds)}</Td>
          <Td>{fmtTime(t.last_seen)}</Td>
        </tr>
      )}
    />
  )
}

function EventList() {
  const q = useQuery({ queryKey: ['events'], queryFn: () => api.get<{ events: GwEvent[] }>('/twag/events?limit=200'), refetchInterval: 3_000, retry: false })
  return (
    <List
      name="Events"
      head={['Time', 'Type', 'Result', 'IMSI', 'MAC', 'SSID', 'AP']}
      rows={q.data?.events}
      error={q.error}
      loading={q.isLoading}
      row={(e, i) => (
        <tr key={`${e.seq}-${i}`}>
          <Td className="whitespace-nowrap">{fmtTime(e.at)}</Td>
          <Td>{title(e.type)}</Td>
          <Td>{e.result && <Badge tone={/^(success|ok)$/i.test(e.result) ? 'ok' : /fail|error|reject/i.test(e.result) ? 'err' : 'neutral'}>{title(e.result)}</Badge>}</Td>
          <Td className="mono">{e.imsi}</Td>
          <Td className="mono">{e.mac}</Td>
          <Td>{e.ssid}</Td>
          <Td>{e.ap}</Td>
        </tr>
      )}
    />
  )
}

export function SessionsPage() {
  return (
    <SectionLayout
      id="sessions"
      header={<PageHeader icon={<Wifi className="size-4.5" />} title="Sessions And APs" description="Who is connected, through which access point." />}
      sections={[
        { id: 'sessions', label: 'Sessions', content: <SessionList /> },
        { id: 'aps', label: 'Access Points', content: <APList /> },
        { id: 'tunnels', label: 'Tunnels', content: <TunnelList /> },
        { id: 'events', label: 'Events', content: <EventList /> },
      ]}
    />
  )
}
