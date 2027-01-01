import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ArrowUpCircle } from 'lucide-react'
import { api } from '@/lib/api'
import type { UpgradeState } from '@/lib/types'
import { Button, Card, CardHeader, Confirm, ErrorBox, Field, Input, PageHeader } from '@/components/ui'
import { Fact, FactCard, JobPanel, Loading } from '@/components/common'
import { Page } from '@/components/layout/AppShell'

const COMMIT = /^[0-9a-f]{40}$/

export function UpgradePage() {
  const q = useQuery({ queryKey: ['upgrade'], queryFn: () => api.get<UpgradeState>('/upgrade'), refetchInterval: 5_000 })
  const [ref, setRef] = useState('')
  const [commit, setCommit] = useState('')
  const [ask, setAsk] = useState<'upgrade' | 'rollback' | null>(null)
  const [job, setJob] = useState('')
  const run = useMutation({
    mutationFn: (v: { dry: boolean }) => api.post<{ job_id: string }>('/upgrade', { ref: ref.trim(), expected_commit: commit.trim(), dry_run: v.dry }),
    onSuccess: (r) => { setAsk(null); setJob(r.job_id) },
  })
  const back = useMutation({
    mutationFn: () => api.post<{ job_id: string }>('/upgrade/rollback'),
    onSuccess: (r) => { setAsk(null); setJob(r.job_id) },
  })
  const ok = ref.trim() && (COMMIT.test(commit.trim()) || COMMIT.test(ref.trim()))
  const build = (label: string, b: Record<string, string> | null) => (
    <FactCard title={label}>
      {b ? Object.entries(b).filter(([k]) => k).map(([k, v]) => <Fact key={k} label={k[0].toUpperCase() + k.slice(1)} value={<span className="mono">{v}</span>} />) : <p className="text-sm text-fg-muted">None.</p>}
    </FactCard>
  )
  return (
    <Page>
      <PageHeader icon={<ArrowUpCircle className="size-4.5" />} title="Upgrade" description="Build and install a pinned commit of EasyAGW; the previous build is kept for a rollback." />
      <ErrorBox error={q.error} className="mb-4" />
      {!q.data ? (!q.error && <Loading />) : (
        <div className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            {build('Installed', q.data.installed)}
            {build('Previous', q.data.previous)}
          </div>
          <Card>
            <CardHeader title="Upgrade To A Release" />
            <div className="space-y-3 p-4">
              <div className="grid gap-3 md:grid-cols-2">
                <Field label="Tag, Branch Or Commit"><Input className="mono" value={ref} onChange={(e) => setRef(e.target.value)} /></Field>
                <Field label="Expected Commit" hint="The full 40-character commit the ref must resolve to."><Input className="mono" value={commit} onChange={(e) => setCommit(e.target.value)} /></Field>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button disabled={!ok} loading={run.isPending} onClick={() => run.mutate({ dry: true })}>Dry Run</Button>
                <Button variant="primary" disabled={!ok} onClick={() => setAsk('upgrade')}>Upgrade</Button>
                <Button variant="outline" disabled={!q.data.rollback_possible} onClick={() => setAsk('rollback')}>Roll Back</Button>
              </div>
              <ErrorBox error={run.error ?? back.error} />
            </div>
          </Card>
          {job && <JobPanel id={job} />}
        </div>
      )}
      <Confirm open={!!ask} onOpenChange={(v) => !v && setAsk(null)} title={ask === 'rollback' ? 'Roll Back To The Previous Build?' : `Upgrade To ${ref}?`} confirmLabel={ask === 'rollback' ? 'Roll Back' : 'Upgrade'} loading={run.isPending || back.isPending} onConfirm={() => (ask === 'rollback' ? back.mutate() : run.mutate({ dry: false }))}>
        The gateway daemon restarts, and this management API may restart too. On a pair, upgrade the standby first.
      </Confirm>
    </Page>
  )
}
