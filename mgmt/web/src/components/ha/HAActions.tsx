// The High Availability Actions tab: the same card-based actions the other EasyCore node HA pages offer, limited to
// what a DB-less gateway supports — switch the active role over, and leave the pair. (The core's maintenance,
// re-seed and archive cards do not apply to EasyAGW and are left out.)
import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeftRight, LogOut } from 'lucide-react'
import { api } from '@/lib/api'
import type { HAStatus, Status } from '@/lib/types'
import { Button, Callout, Card, CardHeader, Confirm, ErrorBox } from '@/components/ui'
import { JobPanel } from '@/components/common'
import { pairNodes } from '@/components/ha/HAStatus'

export function HAActions({ ha, status, onReplace }: { ha: HAStatus; status: Status | undefined; onReplace: () => void }) {
  const qc = useQueryClient()
  const [swTarget, setSwTarget] = useState<'a' | 'b' | null>(null)
  const [leaveOpen, setLeaveOpen] = useState(false)
  const [leaveJob, setLeaveJob] = useState<string>()
  const nodes = pairNodes(ha, status)
  const standby = nodes.find((n) => n.role !== 'active')
  const block = !standby?.eligible || !!ha.stale
  const switchover = useMutation({
    mutationFn: (t: 'a' | 'b') => api.post<{ accepted: boolean; reason?: string }>('/ha/switchover', { target: t }),
    onSuccess: () => {
      setSwTarget(null)
      void qc.invalidateQueries()
    },
  })
  const leave = useMutation({
    mutationFn: () => api.post<{ job_id: string }>('/ha/leave', { acknowledge: true, force: false }),
    onSuccess: (r) => {
      setLeaveOpen(false)
      setLeaveJob(r.job_id)
    },
  })
  return (
    <>
      <Card>
        <CardHeader
          title="Switch over"
          description="Move the gateway to the other node: this node stops serving and the standby takes over the floating RADIUS address. Planned work on the active node starts here."
          actions={
            <Button variant="primary" disabled={block || !standby} onClick={() => { switchover.reset(); if (standby) setSwTarget(standby.letter) }}>
              <ArrowLeftRight className="size-3.5" /> Switch Over
            </Button>
          }
        />
        <div className="px-4 py-3 text-[13px]">
          {ha.stale ? (
            <p className="text-fg-muted">The HA controller is not answering, so a switchover cannot start now.</p>
          ) : !standby?.eligible ? (
            <p className="text-fg-muted">The standby is not eligible yet{standby?.reason ? `: ${standby.reason}` : ''}.</p>
          ) : (
            <p>Hand the active role and the floating address to Node {standby.letter.toUpperCase()}.</p>
          )}
          {switchover.data?.accepted && <Callout tone="info" className="mt-2">Switchover started. {switchover.data.reason}</Callout>}
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Leave the pair"
          description="Take this node out of the pair: it becomes a single node again. The other node keeps serving."
          actions={
            <Button variant="danger" onClick={() => { leave.reset(); setLeaveOpen(true) }}>
              <LogOut className="size-3.5" /> Leave
            </Button>
          }
        />
        <div className="px-4 py-3 text-[13px] text-fg-muted">
          To re-pair from scratch instead, use the{' '}
          <button type="button" className="text-accent underline" onClick={onReplace}>
            Pairing
          </button>{' '}
          tab.
        </div>
      </Card>
      {leaveJob && <JobPanel id={leaveJob} onDone={() => { setLeaveJob(undefined); void qc.invalidateQueries() }} />}
      <Confirm
        open={!!swTarget}
        onOpenChange={(v) => !v && setSwTarget(null)}
        title={`Switch over to Node ${swTarget?.toUpperCase()}?`}
        confirmLabel="Switch Over"
        loading={switchover.isPending}
        onConfirm={() => swTarget && switchover.mutate(swTarget)}
      >
        The HA controller hands the active role and the floating address to Node {swTarget?.toUpperCase()}.
        <ErrorBox error={switchover.error} className="mt-3" />
      </Confirm>
      <Confirm
        open={leaveOpen}
        onOpenChange={setLeaveOpen}
        title="Leave the pair?"
        confirmLabel="Leave"
        danger
        loading={leave.isPending}
        onConfirm={() => leave.mutate()}
      >
        This node leaves the pair and becomes a single node. The other node keeps serving.
        <ErrorBox error={leave.error} className="mt-3" />
      </Confirm>
    </>
  )
}
