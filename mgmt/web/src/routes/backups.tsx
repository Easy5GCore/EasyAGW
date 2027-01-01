import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Archive } from 'lucide-react'
import { toast } from 'sonner'
import { api, download, errorMessage, request } from '@/lib/api'
import type { MockRestore, StoredBackup } from '@/lib/types'
import { Badge, Button, Card, CardHeader, Confirm, ErrorBox, Field, Input, PageHeader, Table, Td, Th } from '@/components/ui'
import { Fact, JobPanel, title } from '@/components/common'
import { Page } from '@/components/layout/AppShell'
import { fmtBytes, fmtTime } from '@/lib/utils'

export function BackupsPage() {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: ['backups'], queryFn: () => api.get<{ backups: StoredBackup[]; keep: number }>('/backups'), refetchInterval: 5_000 })
  const [pass, setPass] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [restorePass, setRestorePass] = useState('')
  const [apply, setApply] = useState(true)
  const [confirm, setConfirm] = useState(false)
  const [del, setDel] = useState('')
  const [job, setJob] = useState('')

  const make = useMutation({
    mutationFn: async (store: boolean) => {
      const res = await request('/backups/full', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ passphrase: pass, store }) })
      if (!store) await download(res, 'easyagw-backup.age')
    },
    onSuccess: () => {
      toast.success('Backup made')
      void qc.invalidateQueries({ queryKey: ['backups'] })
    },
  })
  const form = (extra: Record<string, string>) => {
    const f = new FormData()
    f.set('passphrase', restorePass)
    for (const [k, v] of Object.entries(extra)) f.set(k, v)
    f.set('file', file!)
    return f
  }
  const inspect = useMutation({ mutationFn: () => api.post<MockRestore>('/backups/inspect', form({})) })
  const restore = useMutation({
    mutationFn: () => api.post<{ restored: string[]; next: string; job_id?: string }>('/restore', form(apply ? { apply: 'true' } : {})),
    onSuccess: (r) => {
      setConfirm(false)
      setJob(r.job_id ?? '')
      toast.success(`Restored ${r.restored.length} files`)
    },
    onError: () => setConfirm(false),
  })
  const get = async (name: string) => {
    try {
      await download(await request(`/backups/${encodeURIComponent(name)}`), name)
    } catch (e) {
      toast.error(errorMessage(e))
    }
  }
  const remove = useMutation({
    mutationFn: () => api.del(`/backups/${encodeURIComponent(del)}`),
    onSuccess: () => {
      setDel('')
      void qc.invalidateQueries({ queryKey: ['backups'] })
    },
  })
  const m = inspect.data
  return (
    <Page>
      <PageHeader icon={<Archive className="size-4.5" />} title="Backups" description="The node's configuration and state as one passphrase-encrypted file." />
      <div className="space-y-4">
        <Card>
          <CardHeader title="Make A Backup" />
          <div className="space-y-3 p-4">
            <Field label="Passphrase" hint="At least 12 characters. It cannot be recovered.">
              <Input type="password" autoComplete="new-password" className="max-w-md" value={pass} onChange={(e) => setPass(e.target.value)} />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" disabled={pass.length < 12} loading={make.isPending} onClick={() => make.mutate(false)}>Make And Download</Button>
              <Button disabled={pass.length < 12} loading={make.isPending} onClick={() => make.mutate(true)}>Make And Keep On The Node</Button>
            </div>
            <ErrorBox error={make.error} />
          </div>
        </Card>
        <Card>
          <CardHeader title="Kept On This Node" description={list.data ? `The newest ${list.data.keep} are kept.` : undefined} />
          <ErrorBox error={list.error ?? remove.error} className="m-3" />
          {list.data?.backups.length ? (
            <Table>
              <thead><tr><Th>Name</Th><Th>Size</Th><Th>Created</Th><Th>Actions</Th></tr></thead>
              <tbody>
                {list.data.backups.map((b) => (
                  <tr key={b.name}>
                    <Td className="mono">{b.name}</Td>
                    <Td>{fmtBytes(b.bytes)}</Td>
                    <Td>{fmtTime(b.created)}</Td>
                    <Td className="whitespace-nowrap">
                      <Button size="sm" variant="ghost" onClick={() => void get(b.name)}>Download</Button>
                      <Button size="sm" variant="ghost" onClick={() => setDel(b.name)}>Delete</Button>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : <p className="p-4 text-sm text-fg-muted">No backups kept.</p>}
        </Card>
        <Card>
          <CardHeader title="Restore" description="Inspect first: it decrypts, verifies and writes nothing." />
          <div className="space-y-3 p-4">
            <input type="file" aria-label="Backup file" accept=".age" onChange={(e) => { setFile(e.target.files?.[0] ?? null); inspect.reset(); restore.reset() }} />
            <Field label="Passphrase"><Input type="password" autoComplete="off" className="max-w-md" value={restorePass} onChange={(e) => { setRestorePass(e.target.value); inspect.reset() }} /></Field>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={apply} onChange={(e) => setApply(e.target.checked)} /> Render the config and restart the gateway afterwards</label>
            <div className="flex gap-2">
              <Button disabled={!file || !restorePass} loading={inspect.isPending} onClick={() => inspect.mutate()}>Inspect</Button>
              <Button variant="danger" disabled={!m?.restorable} onClick={() => setConfirm(true)}>Restore</Button>
            </div>
            <ErrorBox error={inspect.error ?? restore.error} />
            {restore.data && <p className="text-sm text-fg-muted">{restore.data.next}</p>}
            {m && (
              <>
                <Fact label="From Node" value={m.node || 'Unknown'} />
                <Fact label="Created" value={fmtTime(m.created)} />
                <Fact label="Restorable" value={m.restorable ? 'Yes' : 'No'} tone={m.restorable ? 'ok' : 'err'} />
                <Table>
                  <thead><tr><Th>File</Th><Th>Size</Th><Th>Compared With This Node</Th></tr></thead>
                  <tbody>
                    {m.files.map((f) => (
                      <tr key={f.path}>
                        <Td className="mono">{f.path}</Td>
                        <Td>{fmtBytes(f.bytes)}</Td>
                        <Td><Badge tone={f.status === 'same' ? 'ok' : 'warn'}>{title(f.status)}</Badge></Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </>
            )}
          </div>
        </Card>
        {job && <JobPanel id={job} />}
      </div>
      <Confirm open={confirm} onOpenChange={setConfirm} danger title="Restore This Backup?" confirmLabel="Restore" loading={restore.isPending} onConfirm={() => restore.mutate()}>
        The node's configuration, owner record and certificate are overwritten by the backup. You may need the owner token saved with it.
      </Confirm>
      <Confirm open={!!del} onOpenChange={(v) => !v && setDel('')} danger title="Delete This Backup?" confirmLabel="Delete" loading={remove.isPending} onConfirm={() => remove.mutate()}>
        <span className="mono">{del}</span>
      </Confirm>
    </Page>
  )
}
