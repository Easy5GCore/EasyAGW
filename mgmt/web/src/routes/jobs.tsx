import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ListChecks } from 'lucide-react'
import { api } from '@/lib/api'
import type { Job } from '@/lib/types'
import { Badge, Button, Card, ErrorBox, PageHeader, Table, Td, Th } from '@/components/ui'
import { JobPanel, Loading, title } from '@/components/common'
import { Page } from '@/components/layout/AppShell'
import { fmtTime } from '@/lib/utils'

export function JobsPage() {
  const q = useQuery({ queryKey: ['jobs'], queryFn: () => api.get<{ jobs: Job[] }>('/jobs'), refetchInterval: 3_000 })
  const [sel, setSel] = useState('')
  const jobs = [...(q.data?.jobs ?? [])].sort((a, b) => b.created.localeCompare(a.created))
  return (
    <Page>
      <PageHeader icon={<ListChecks className="size-4.5" />} title="Jobs" description="The node's operation history (the last 100)." />
      <ErrorBox error={q.error} className="mb-4" />
      <div className="space-y-4">
        {sel && <JobPanel id={sel} />}
        <Card>
          {!q.data ? <Loading /> : (
            <Table>
              <thead><tr><Th>Created</Th><Th>Title</Th><Th>State</Th><Th /></tr></thead>
              <tbody>
                {jobs.map((j) => (
                  <tr key={j.id}>
                    <Td className="whitespace-nowrap">{fmtTime(j.created)}</Td>
                    <Td>{j.title}</Td>
                    <Td><Badge tone={j.state === 'done' ? 'ok' : j.state === 'failed' ? 'err' : 'info'}>{title(j.state)}</Badge></Td>
                    <Td><Button size="sm" variant="ghost" onClick={() => setSel(j.id)}>View Log</Button></Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
    </Page>
  )
}
