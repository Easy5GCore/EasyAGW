// The High Availability Overview: the same card-based look every EasyCore node's HA page uses (the packet core,
// EasyIMS and EasyDNS) — the cluster diagram, both nodes side by side, whether the standby can take over and the
// gateway's own health. EasyAGW is DB-less, so the core's replication, OSPF-detail and IMS cards do not apply and
// are left out; nothing is invented.
import { type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { HAStatus, Status } from '@/lib/types'
import type { ClusterHere, ClusterModel } from '@/lib/cluster'
import { agwSwitchCall, agwSwitchCaps } from '@/lib/clusteractions'
import { Badge, Callout, Card, CardHeader } from '@/components/ui'
import { roleTone, title, type Tone } from '@/components/common'
import { useNow } from '@/lib/hooks'
import { ClusterDiagram } from '@/components/ha/ClusterDiagram'

type Row = [label: string, value: ReactNode, tone?: Tone]

/** Rows is the key/value list the node HA pages use: a label column and a value, one per line. */
function Rows({ rows }: { rows: Row[] }) {
  return (
    <dl className="divide-y divide-line/70">
      {rows.map(([k, v, tone]) => (
        <div key={k} className="grid gap-x-3 gap-y-0.5 px-4 py-2 text-[13px] sm:grid-cols-[9.5rem_1fr]">
          <dt className="text-fg-muted">{k}</dt>
          <dd className="min-w-0 break-words">{tone ? <Badge tone={tone}>{v}</Badge> : v}</dd>
        </div>
      ))}
    </dl>
  )
}

export interface NodeInfo {
  letter: 'a' | 'b'
  name: string
  management: string
  loopback?: string
  role: string
  eligible?: boolean
  reason?: string
  self: boolean
}

/** pairNodes is this node's pair as it knows it: GET /ha/status (roles, eligibility, peer) and GET /status (own letter). */
export function pairNodes(ha: HAStatus, st: Status | undefined): NodeInfo[] {
  const me = st?.node.letter === 'b' ? 'b' : 'a'
  const other = me === 'a' ? 'b' : 'a'
  const self: NodeInfo = { letter: me, self: true, name: st?.node.name || 'This node', management: st?.node.management || '', role: ha.status?.role || ha.role || '', eligible: ha.status?.eligible, reason: ha.status?.not_eligible }
  const peer: NodeInfo = { letter: other, self: false, name: ha.peer?.name || 'Peer', management: ha.peer?.management || ha.status?.peer.management || '', loopback: ha.peer?.loopback, role: ha.status?.peer.role || '', eligible: ha.status?.peer.eligible }
  return me === 'a' ? [self, peer] : [peer, self]
}

/** NodePanel is one node's column in the Nodes card. */
function NodePanel({ n }: { n: NodeInfo }) {
  const rows: Row[] = [
    ['Host', n.name],
    ['Management', n.management || '—'],
    ...(n.loopback ? ([['Loopback', n.loopback]] as Row[]) : []),
    ['Eligible', n.eligible === undefined ? 'Unknown' : n.eligible ? 'Yes' : 'No', n.eligible === undefined ? 'neutral' : n.eligible ? 'ok' : 'err'],
  ]
  return (
    <div className="h-full min-w-0 rounded-lg border border-line">
      <div className="flex items-center justify-between gap-2 border-b border-line px-4 py-2">
        <div className="text-[13px] font-semibold">
          Node {n.letter.toUpperCase()} <span className="ml-1 font-normal text-fg-muted">{n.self ? 'This Node' : 'Peer, as Last Heard'}</span>
        </div>
        <Badge tone={roleTone(n.role)}>{title(n.role)}</Badge>
      </div>
      <Rows rows={rows} />
      {n.eligible === false && n.reason && <p className="px-4 pb-3 text-[12px] text-err">{n.reason}</p>}
    </div>
  )
}

/** here is the node this page is served from, for the diagram's This Host pill. */
function hereOf(st: Status | undefined): ClusterHere {
  return { kind: 'agw', node: st?.node.letter === 'b' ? 'b' : 'a' }
}

/**
 * ClusterCard is the EasyCore cluster at a glance: the same live diagram on the HA page of every product, drawn for
 * the node this page is served from (here gets the This Host pill), with each card's Make Active wired to switch a
 * pair. Shared by the Overview and the single-node view, exactly as the core's HA page does.
 */
export function ClusterCard({ here }: { here: ClusterHere }) {
  const now = useNow(1000)
  const cluster = useQuery({ queryKey: ['ha-cluster'], queryFn: () => api.get<ClusterModel>('/ha/cluster'), refetchInterval: 3_000, retry: false })
  return (
    <Card>
      <CardHeader
        title="The Cluster at a Glance"
        description="Every pair of the stack: the packet core, EasyIMS, the ePDG, EasyDNS and this Wi-Fi gateway. Each node with its role and addresses, the floating address on the node that holds it, and each pair's link and heartbeat; this node is marked This Host."
      />
      <div className="p-4">
        <ClusterDiagram model={cluster.data} now={now} here={here} actions={{ caps: agwSwitchCaps(null, true), onMakeActive: agwSwitchCall((path, body) => api.post(path, body)) }} />
        {cluster.error && <p className="mt-2 text-[12px] text-fg-muted">The cluster view could not be read: {(cluster.error as Error).message}</p>}
      </div>
    </Card>
  )
}

/**
 * HAStatusView is the pair's state as this node reads it: the cluster diagram, the two nodes side by side, whether
 * the standby can take over, and the gateway's own health. Read-only.
 */
export function HAStatusView({ ha, status }: { ha: HAStatus; status: Status | undefined }) {
  const health = useQuery({ queryKey: ['ha-health'], queryFn: () => api.get<{ ok?: boolean; error?: string; checks?: Record<string, unknown> }>('/ha/health'), refetchInterval: 5_000, retry: false })
  const nodes = pairNodes(ha, status)
  const standby = nodes.find((n) => n.role !== 'active')
  return (
    <>
      {ha.stale && <Callout tone="warn">The HA controller is not answering; these figures may be old.</Callout>}
      <ClusterCard here={hereOf(status)} />
      <Card>
        <CardHeader title="Nodes" description="Both nodes side by side: this node's own figures, the peer's from its last heartbeat." />
        <div className="grid items-stretch gap-4 p-4 lg:grid-cols-2">
          {nodes.map((n) => (
            <NodePanel key={n.letter} n={n} />
          ))}
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Can the Standby Take Over?"
          description="The standby must be eligible for a failover or a switchover; the controller checks again before it acts."
          actions={<Badge tone={standby?.eligible ? 'ok' : 'err'}>{standby?.eligible ? 'Yes' : 'No'}</Badge>}
        />
        <div className="px-4 py-3 text-[13px]">
          {standby?.eligible ? (
            <p>Node {standby.letter.toUpperCase()} is eligible and can take the gateway over.</p>
          ) : (
            <p className="text-fg-muted">{standby?.reason || 'The standby is not eligible to take over.'}</p>
          )}
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Gateway Health"
          description="The gateway daemon's own health checks on the active node (the standby's data plane stays idle until it takes over)."
          actions={<Badge tone={health.error ? 'neutral' : health.data?.ok === false ? 'err' : 'ok'}>{health.error ? 'Unknown' : health.data?.ok === false ? 'Attention' : 'Healthy'}</Badge>}
        />
        {health.error ? (
          <div className="px-4 py-3 text-[13px] text-err">{(health.error as Error).message}</div>
        ) : (
          <Rows
            rows={[
              ['Healthy', health.data ? (health.data.ok === false ? 'No' : 'Yes') : 'Checking', health.data?.ok === false ? 'err' : 'ok'],
              ...Object.entries(health.data?.checks ?? {}).map(([k, v]): Row => [title(k), typeof v === 'boolean' ? (v ? 'OK' : 'Failed') : JSON.stringify(v), v === false ? 'err' : 'ok']),
            ]}
          />
        )}
      </Card>
    </>
  )
}
