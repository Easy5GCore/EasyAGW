import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { api } from '@/lib/api'
import { useLogout } from '@/lib/auth'
import type { Owner } from '@/lib/types'
import { Button, Card, CardHeader, Confirm, ErrorBox, Field, Input, PageHeader, Table, Td, Th } from '@/components/ui'
import { Fact, Loading } from '@/components/common'
import { Page } from '@/components/layout/AppShell'
import { fmtTime } from '@/lib/utils'

const PHRASE = 'release this node'

export function OwnerPage() {
  const q = useQuery({ queryKey: ['owner'], queryFn: () => api.get<Owner>('/owner'), refetchInterval: 5_000 })
  const logout = useLogout()
  const [ask, setAsk] = useState(false)
  const [typed, setTyped] = useState('')
  const release = useMutation({ mutationFn: () => api.post('/owner/release'), onSuccess: logout })
  const o = q.data
  return (
    <Page>
      <PageHeader icon={<KeyRound className="size-4.5" />} title="Ownership" description="Who holds this node's owner token." />
      <ErrorBox error={q.error} className="mb-4" />
      {!o ? (!q.error && <Loading />) : (
        <div className="space-y-4">
          <Card>
            <CardHeader title="Owner" />
            <div className="space-y-2 p-4">
              <Fact label="Owned" value={o.owned ? 'Yes' : 'No'} tone={o.owned ? 'ok' : 'err'} />
              <Fact label="Manager" value={o.manager_name || 'None'} />
              <Fact label="Manager URL" value={o.manager_url || 'None'} />
              <Fact label="Manager Version" value={o.version || 'Unknown'} />
              <Fact label="Claimed" value={fmtTime(o.claimed_at)} />
              <Fact label="Token Prefix" value={o.token_prefix || 'None'} />
              <Fact label="Allowed Callers" value={o.caller_addresses?.join(', ') || 'Any'} />
            </div>
          </Card>
          {!!o.nodes?.length && (
            <Card>
              <CardHeader title="Nodes" />
              <Table>
                <thead><tr><Th>Node</Th><Th>Name</Th><Th>URL</Th></tr></thead>
                <tbody>{o.nodes.map((n, i) => <tr key={i}><Td>{n.letter?.toUpperCase()}</Td><Td>{n.name}</Td><Td className="mono">{n.url}</Td></tr>)}</tbody>
              </Table>
            </Card>
          )}
          <Card>
            <CardHeader title="Release The Node" description="Gives the node back: the owner token stops working and you are signed out. A new claim is needed to manage it again." />
            <div className="p-4"><Button variant="danger" onClick={() => { setTyped(''); setAsk(true) }}>Release</Button></div>
          </Card>
        </div>
      )}
      <Confirm open={ask} onOpenChange={setAsk} danger title="Release This Node?" confirmLabel="Release" confirmDisabled={typed !== PHRASE} loading={release.isPending} onConfirm={() => release.mutate()}>
        <Field label={`Type "${PHRASE}" To Confirm`}><Input value={typed} onChange={(e) => setTyped(e.target.value)} /></Field>
        <ErrorBox error={release.error} className="mt-3" />
      </Confirm>
    </Page>
  )
}
