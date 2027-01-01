import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Server } from 'lucide-react'
import { toast } from 'sonner'
import { api, errorMessage } from '@/lib/api'
import type { Unit } from '@/lib/types'
import { Badge, Button, Card, Confirm, ErrorBox, PageHeader, Table, Td, Th } from '@/components/ui'
import { JobPanel, Loading, title } from '@/components/common'
import { Page } from '@/components/layout/AppShell'

type Act = { name: string; action: string }

export function ServicesPage() {
  const q = useQuery({ queryKey: ['services'], queryFn: () => api.get<{ units: Unit[] }>('/services'), refetchInterval: 3_000 })
  const [ask, setAsk] = useState<Act | null>(null)
  const [job, setJob] = useState('')
  const run = useMutation({
    mutationFn: (a: Act) => api.post<{ job_id: string }>(`/services/${a.name}/${a.action}`),
    onSuccess: (r) => {
      setAsk(null)
      setJob(r.job_id)
    },
    onError: (e) => toast.error(errorMessage(e)),
  })
  // The same limits as the server: the API only restarts itself, and only the gateway daemon reloads.
  const actions = (u: Unit) => (u.name === 'easyagw-api.service' ? ['restart'] : ['start', 'stop', 'restart', ...(u.name === 'easyagw.service' ? ['reload'] : [])])
  return (
    <Page>
      <PageHeader icon={<Server className="size-4.5" />} title="Services" description="The kit's systemd units." />
      <ErrorBox error={q.error} className="mb-4" />
      <div className="space-y-4">
        <Card>
          {!q.data ? <Loading /> : (
            <Table>
              <thead><tr><Th>Unit</Th><Th>State</Th><Th>Enabled</Th><Th>PID</Th><Th>Since</Th><Th>Actions</Th></tr></thead>
              <tbody>
                {q.data.units.map((u) => (
                  <tr key={u.name}>
                    <Td className="mono">{u.name}</Td>
                    <Td><Badge tone={u.active === 'active' ? 'ok' : 'err'}>{title(u.active)} ({u.sub})</Badge></Td>
                    <Td>{title(u.enabled)}</Td>
                    <Td className="mono">{u.pid || ''}</Td>
                    <Td className="whitespace-nowrap">{u.since}</Td>
                    <Td className="whitespace-nowrap">
                      {actions(u).map((a) => (
                        <Button key={a} size="sm" variant="ghost" onClick={() => (a === 'stop' || a === 'restart' ? setAsk({ name: u.name, action: a }) : run.mutate({ name: u.name, action: a }))}>{title(a)}</Button>
                      ))}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
        {job && <JobPanel id={job} />}
      </div>
      <Confirm open={!!ask} onOpenChange={(v) => !v && setAsk(null)} danger={ask?.action === 'stop'} title={`${title(ask?.action)} ${ask?.name}?`} confirmLabel={title(ask?.action)} loading={run.isPending} onConfirm={() => ask && run.mutate(ask)}>
        Service to subscribers can be interrupted.
      </Confirm>
    </Page>
  )
}
