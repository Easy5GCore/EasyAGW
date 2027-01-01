// The node's own pair, drawn from what this node knows: GET /ha/status (roles, eligibility, peer) and GET /status
// (this node's floating address). Nothing else is drawn: no invented neighbours.
//
// TODO(ha-diagram): every product's HA page is meant to show the same live 8-host cluster diagram (EasyIMS
// web/src/components/ha/ClusterDiagram.tsx, fed by lib/cluster.ts). It needs the cluster view of all pairs, which
// easyagw-api does not serve. Once it does (or EasyManager provides it), replace this component with the shared one.
import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeftRight } from 'lucide-react'
import { api } from '@/lib/api'
import type { HAStatus, Status } from '@/lib/types'
import { Badge, Button, Confirm, ErrorBox } from '@/components/ui'
import { Fact, roleTone, title } from '@/components/common'
import { cn } from '@/lib/utils'

interface Node { letter: 'a' | 'b'; name: string; management: string; loopback?: string; role: string; eligible?: boolean; reason?: string; self: boolean }

export function pairNodes(ha: HAStatus, st: Status | undefined): Node[] {
  const me = st?.node.letter === 'b' ? 'b' : 'a'
  const other = me === 'a' ? 'b' : 'a'
  const self: Node = { letter: me, self: true, name: st?.node.name || 'This node', management: st?.node.management || '', role: ha.status?.role || ha.role || '', eligible: ha.status?.eligible, reason: ha.status?.not_eligible }
  const peer: Node = { letter: other, self: false, name: ha.peer?.name || 'Peer', management: ha.peer?.management || ha.status?.peer.management || '', loopback: ha.peer?.loopback, role: ha.status?.peer.role || '', eligible: ha.status?.peer.eligible }
  return me === 'a' ? [self, peer] : [peer, self]
}

export function NodePair({ ha, status }: { ha: HAStatus; status: Status | undefined }) {
  const qc = useQueryClient()
  const [target, setTarget] = useState<'a' | 'b' | null>(null)
  const switchover = useMutation({
    mutationFn: (t: 'a' | 'b') => api.post<{ accepted: boolean; reason?: string }>('/ha/switchover', { target: t }),
    onSuccess: () => {
      setTarget(null)
      void qc.invalidateQueries()
    },
  })
  const nodes = pairNodes(ha, status)
  const floating = status?.floating
  const linkBad = !!ha.stale || !ha.status
  return (
    <>
      <div className="grid items-stretch gap-3 md:grid-cols-[1fr_7rem_1fr]">
        {nodes.map((n, i) => (
          <div key={n.letter} className={cn('panel flex flex-col gap-2 border-2 p-4 md:row-start-1', i === 0 ? 'md:col-start-1' : 'md:col-start-3', n.role === 'active' ? 'border-ok/60' : n.role === 'standby' ? 'border-info/60' : 'border-warn/60')}>
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold">
                Node {n.letter.toUpperCase()} {n.self && <span className="text-xs font-normal text-fg-muted">(this node)</span>}
              </div>
              <Badge tone={roleTone(n.role)}>Role: {title(n.role)}</Badge>
            </div>
            <Fact label="Host" value={n.name} />
            <Fact label="Management" value={n.management || 'Unknown'} />
            {n.loopback && <Fact label="Loopback" value={n.loopback} />}
            <Fact label="Eligible" value={n.eligible === undefined ? 'Unknown' : n.eligible ? 'Yes' : 'No'} tone={n.eligible === undefined ? 'neutral' : n.eligible ? 'ok' : 'err'} />
            {!n.eligible && n.reason && <p className="text-[12px] text-err">{n.reason}</p>}
            {floating?.address && n.role === 'active' && (
              <div className="rounded-md border border-ok/40 bg-ok-soft px-2.5 py-1.5 text-[13px]">
                Floating TWAG_IP: <span className="mono font-semibold">{floating.address}</span>
              </div>
            )}
            <div className="mt-auto pt-1">
              {n.role !== 'active' && (
                <Button variant="primary" size="sm" disabled={!n.eligible || !!ha.stale} onClick={() => { switchover.reset(); setTarget(n.letter) }}>
                  <ArrowLeftRight className="size-3.5" /> Make Active
                </Button>
              )}
            </div>
          </div>
        ))}
        <div className="flex flex-col items-center justify-center gap-1 md:col-start-2 md:row-start-1">
          <div className={cn('h-8 w-0.5 md:h-0.5 md:w-full', linkBad ? 'bg-err' : 'bg-ok')} />
          <Badge tone={linkBad ? 'err' : 'ok'}>Pair: {linkBad ? 'Stale' : 'Healthy'}</Badge>
        </div>
      </div>
      {floating?.address && (
        <Fact label="Floating Address On This Node" value={`${floating.address} ${floating.present ? 'Present' : 'Absent'}`} tone={floating.present === (status?.role === 'active') ? 'ok' : 'err'} />
      )}
      <Confirm open={!!target} onOpenChange={(v) => !v && setTarget(null)} title={`Make Node ${target?.toUpperCase()} Active?`} confirmLabel="Make Active" loading={switchover.isPending} onConfirm={() => target && switchover.mutate(target)}>
        The HA controller hands the active role and the floating address to Node {target?.toUpperCase()}.
        <ErrorBox error={switchover.error} className="mt-3" />
      </Confirm>
    </>
  )
}
