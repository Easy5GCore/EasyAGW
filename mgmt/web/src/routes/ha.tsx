import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link2, ServerCog, UserPlus } from 'lucide-react'
import { api } from '@/lib/api'
import type { HAStatus } from '@/lib/types'
import { useStatus } from '@/lib/hooks'
import { Button, Callout, Card, CardHeader, ErrorBox, PageHeader } from '@/components/ui'
import { Loading, SectionLayout } from '@/components/common'
import { ClusterCard, HAStatusView } from '@/components/ha/HAStatus'
import { HAActions } from '@/components/ha/HAActions'
import { HAPairingView } from '@/components/ha/HAPairing'

/** SingleNode: this node is not paired — the same offer the other products show, to make or join a pair. */
function SingleNode({ onPair }: { onPair: () => void }) {
  return (
    <>
      <ClusterCard here={{ kind: 'agw', node: 'a' }} />
      <Card>
        <CardHeader title="This node is a single node" description="It is not part of a high-availability pair." />
        <div className="space-y-3 px-4 py-3 text-[13px]">
          <p>
            A pair is two nodes: the active node runs the Wi-Fi gateway and holds the floating RADIUS address, TWAG_IP; the standby takes over within seconds when the
            active node fails, or on a switchover. The upstream router's OSPF view decides which node may serve, so the two are never active together.
          </p>
          <p className="text-fg-muted">
            To make a pair, install EasyAGW on a second machine with the same interface names, on the same transit network. Then make a join code on that node and the
            pair from this one.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={onPair}>
              <Link2 className="size-3.5" /> Make a pair from this node
            </Button>
            <Button onClick={onPair}>
              <UserPlus className="size-3.5" /> Join a pair as standby
            </Button>
          </div>
        </div>
      </Card>
    </>
  )
}

/**
 * HAPage is the High availability page, in the same shape as the other EasyCore node HA pages: Overview (the pair's
 * live state and the cluster diagram), Actions (switch over, leave) and Pairing. A single node shows the offer to
 * make or join a pair on the Overview.
 */
export function HAPage() {
  const ha = useQuery({ queryKey: ['ha-status'], queryFn: () => api.get<HAStatus>('/ha/status'), refetchInterval: 2_000 })
  const status = useStatus()
  const [section, setSection] = useState(() => new URLSearchParams(location.search).get('section') || 'overview')
  const h = ha.data
  const header = (
    <PageHeader
      icon={<ServerCog className="size-4.5" />}
      title="High availability"
      description="Two nodes, one active and one standby: the pair's live state, the actions on it, and pairing from the web UI."
    />
  )
  if (!h)
    return (
      <div className="p-6">
        {header}
        {ha.error ? <ErrorBox error={ha.error} /> : <Loading />}
      </div>
    )
  const sections = [
    { id: 'overview', label: 'Overview', content: h.paired ? <HAStatusView ha={h} status={status.data} /> : <SingleNode onPair={() => setSection('pairing')} /> },
    {
      id: 'actions',
      label: 'Actions',
      content: h.paired ? <HAActions ha={h} status={status.data} onReplace={() => setSection('pairing')} /> : <Callout tone="info">This node is not part of a pair. Use Pairing to make or join one.</Callout>,
    },
    { id: 'pairing', label: 'Pairing', content: <HAPairingView paired={h.paired} role={h.role ?? ''} status={status.data} /> },
  ]
  return <SectionLayout id="ha" header={header} sections={sections} current={section} onSelect={setSection} />
}
