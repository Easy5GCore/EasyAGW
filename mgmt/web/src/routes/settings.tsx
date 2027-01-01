// The site keys (PUT /settings writes the file, POST /settings/apply renders it). A network change arms the confirm
// window, shown on every page by the shell.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Settings2 } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError, errorMessage } from '@/lib/api'
import type { Field as SiteField, Settings } from '@/lib/types'
import { Badge, Button, Callout, Card, Confirm, ErrorBox, Field, Input, PageActionBar, PageHeader, Select } from '@/components/ui'
import { JobPanel, Loading, SectionLayout, title } from '@/components/common'

const GROUPS: Record<string, string> = { service: 'Service', access: 'Access', radsec: 'RadSec', tunnel: 'Tunnel', network: 'Network', pair: 'Pair' }
const MASK = '********'

export function SettingsPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['settings'], queryFn: () => api.get<Settings>('/settings'), refetchInterval: 5_000 })
  const [draft, setDraft] = useState<Record<string, string>>({})
  // The hash the draft was started on, so a change of the file underneath is refused, not overwritten.
  const [base, setBase] = useState('')
  const [job, setJob] = useState('')
  const [overwrite, setOverwrite] = useState<null | boolean>(null)
  const s = q.data
  const dirty = Object.keys(draft)

  const save = useMutation({
    mutationFn: async (v: { apply: boolean; accept?: boolean }) => {
      await api.put('/settings', { values: draft, hash: base, accept_hand_edits: v.accept })
      return v.apply
    },
    onSuccess: (apply) => {
      setDraft({})
      setOverwrite(null)
      toast.success('Settings saved')
      void qc.invalidateQueries({ queryKey: ['settings'] })
      if (apply) run.mutate({})
    },
    onError: (e, v) => {
      if (e instanceof ApiError && e.code === 'settings.hand_edited') setOverwrite(v.apply)
    },
  })
  const run = useMutation({
    mutationFn: (v: { dry_run?: boolean; network?: boolean }) => api.post<{ job_id: string }>('/settings/apply', v),
    onSuccess: (r) => setJob(r.job_id),
    onError: (e) => toast.error(errorMessage(e)),
  })

  if (!s) return <div className="p-6">{q.error ? <ErrorBox error={q.error} /> : <Loading />}</div>

  const change = (k: string, v: string) => {
    if (!dirty.length) setBase(s.hash)
    setDraft((d) => {
      const next = { ...d, [k]: v }
      if (v === (s.values[k] ?? '')) delete next[k]
      return next
    })
  }
  const groups = [...new Set(s.fields.map((f) => f.group))]
  const header = (
    <>
      <PageHeader
        icon={<Settings2 className="size-4.5" />}
        title="Site Settings"
        description="The node's site file: service, access, tunnel and network keys. Saving writes the file; applying renders it."
        actions={<Badge tone={s.applied_differs ? 'warn' : 'ok'}>Applied: {s.applied_differs ? 'No' : 'Yes'}</Badge>}
      />
      <div className="mb-4 space-y-3">
        {s.validation?.length ? <Callout tone="err" title="The Saved File Is Not Valid">{s.validation.join('; ')}</Callout> : null}
        {s.hand_edited?.length ? <Callout tone="warn">Edited by hand since the last write: {s.hand_edited.join(', ')}</Callout> : null}
        {s.kept_new_files?.length ? (
          <Callout tone="warn" title="Kept New Versions">
            {s.kept_new_files.join(', ')}. <Link to="/files" className="text-accent hover:underline">Resolve them on the Files page</Link>.
          </Callout>
        ) : null}
        {dirty.length > 0 && base !== s.hash && <Callout tone="warn">The site file changed since you started editing. Saving is refused; discard and edit again.</Callout>}
        <ErrorBox error={save.error} />
        {job && <JobPanel id={job} />}
      </div>
    </>
  )
  const control = (f: SiteField) => {
    const v = draft[f.key] ?? s.values[f.key] ?? ''
    if (f.enum)
      return (
        <Select className="w-full" value={v} onChange={(e) => change(f.key, e.target.value)}>
          <option value="">Default{f.default ? ` (${f.default})` : ''}</option>
          {f.enum.map((o) => <option key={o} value={o}>{o}</option>)}
        </Select>
      )
    return (
      <Input
        className="mono"
        type={f.secret ? 'password' : 'text'}
        autoComplete={f.secret ? 'new-password' : 'off'}
        value={v}
        placeholder={f.default}
        onFocus={(e) => v === MASK && e.target.select()}
        onChange={(e) => change(f.key, e.target.value)}
      />
    )
  }
  const footer = (
    <PageActionBar className="mt-0 px-4">
      <Badge tone={dirty.length ? 'warn' : 'neutral'}>Unsaved Changes: {dirty.length}</Badge>
      <Button variant="outline" disabled={!dirty.length} onClick={() => { setDraft({}); save.reset() }}>Discard</Button>
      <Button variant="outline" disabled={dirty.length > 0} loading={run.isPending && run.variables?.dry_run} onClick={() => run.mutate({ dry_run: true })}>Preview Apply</Button>
      <Button disabled={!dirty.length} loading={save.isPending} onClick={() => save.mutate({ apply: false })}>Save</Button>
      <Button variant="primary" loading={save.isPending || run.isPending} disabled={!dirty.length && !s.applied_differs} onClick={() => (dirty.length ? save.mutate({ apply: true }) : run.mutate({}))}>
        {dirty.length ? 'Save And Apply' : 'Apply'}
      </Button>
    </PageActionBar>
  )
  return (
    <>
      <SectionLayout
        id="settings"
        header={header}
        footer={footer}
        sections={groups.map((g) => ({
          id: g,
          label: GROUPS[g] ?? title(g),
          content: (
            <Card>
              <div className="grid gap-4 p-4 md:grid-cols-2">
                {s.fields.filter((f) => f.group === g).map((f) => (
                  <div key={f.key} className="min-w-0">
                    <Field label={`${f.label || f.key}${f.required ? ' *' : ''}`} hint={f.help}>{control(f)}</Field>
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      <span className="mono text-[11px] text-fg-subtle">{f.key}</span>
                      {f.network && <Badge tone="warn">Network</Badge>}
                      {f.per_node && <Badge>Per Node</Badge>}
                      {f.key in draft && <Badge tone="info">Changed</Badge>}
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          ),
        }))}
      />
      <Confirm open={overwrite !== null} onOpenChange={(v) => !v && setOverwrite(null)} title="Overwrite Hand Edits?" danger confirmLabel="Take My Values" loading={save.isPending} onConfirm={() => save.mutate({ apply: !!overwrite, accept: true })}>
        {save.error?.message}
      </Confirm>
    </>
  )
}
