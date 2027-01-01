import { useQuery } from '@tanstack/react-query'
import { Link2 } from 'lucide-react'
import { api } from '@/lib/api'
import type { HAStatus } from '@/lib/types'
import type { ClusterModel } from '@/lib/cluster'
import { useStatus } from '@/lib/hooks'
import { agwSwitchCall, agwSwitchCaps } from '@/lib/clusteractions'
import { Badge, Callout, ErrorBox, PageHeader } from '@/components/ui'
import { Fact, FactCard, Loading, SectionLayout, roleTone, title } from '@/components/common'
import { NodePair } from '@/components/ha/NodePair'
import { ClusterDiagram } from '@/components/ha/ClusterDiagram'
import { HAPairingView } from '@/components/ha/HAPairing'

export function HAPage() {
  const ha = useQuery({ queryKey: ['ha-status'], queryFn: () => api.get<HAStatus>('/ha/status'), refetchInterval: 2_000 })
  const health = useQuery({ queryKey: ['ha-health'], queryFn: () => api.get<{ ok?: boolean; error?: string; checks?: Record<string, unknown> }>('/ha/health'), refetchInterval: 5_000, retry: false })
  const cluster = useQuery({ queryKey: ['ha-cluster'], queryFn: () => api.get<ClusterModel>('/ha/cluster'), refetchInterval: 3_000, retry: false })
  const status = useStatus()
  const h = ha.data
  const header = (
    <PageHeader
      icon={<Link2 className="size-4.5" />}
      title="High Availability"
      description="This node's active/standby pair."
      actions={h && <Badge tone={h.paired ? roleTone(h.role) : 'neutral'}>{h.paired ? `Role: ${title(h.role)}` : 'Paired: No'}</Badge>}
    />
  )
  if (!h) return <div className="p-6">{header}{ha.error ? <ErrorBox error={ha.error} /> : <Loading />}</div>
  const overview = (
    <>
      {h.error && <Callout tone="err" title="The HA Controller Does Not Answer">{h.error}</Callout>}
      {h.paired ? <NodePair ha={h} status={status.data} /> : <Callout tone="info">This node is not part of a pair. Use Pairing to make or join one.</Callout>}
      <FactCard title="Gateway Health">
        {health.error ? (
          <Fact label="Health" value={health.error.message} tone="err" />
        ) : (
          <>
            <Fact label="Healthy" value={health.data ? (health.data.ok === false ? 'No' : 'Yes') : 'Checking'} tone={health.data?.ok === false ? 'err' : 'ok'} />
            {Object.entries(health.data?.checks ?? {}).map(([k, v]) => (
              <Fact key={k} label={title(k)} value={typeof v === 'boolean' ? (v ? 'OK' : 'Failed') : JSON.stringify(v)} tone={v === false ? 'err' : 'ok'} />
            ))}
          </>
        )}
      </FactCard>
    </>
  )
  const clusterView = (
    <>
      {cluster.error && <ErrorBox error={cluster.error} />}
      <ClusterDiagram
        model={cluster.data}
        here={{ kind: 'agw', node: status.data?.node?.letter ?? 'a' }}
        actions={{ caps: agwSwitchCaps(null, true), onMakeActive: agwSwitchCall((path, body) => api.post(path, body)) }}
      />
    </>
  )
  return (
    <SectionLayout
      id="ha"
      header={header}
      sections={[
        { id: 'overview', label: 'Overview', content: overview },
        { id: 'cluster', label: 'Cluster', content: clusterView },
        { id: 'pairing', label: 'Pairing', content: <HAPairingView paired={h.paired} role={h.role ?? ''} status={status.data} /> },
      ]}
    />
  )
}
