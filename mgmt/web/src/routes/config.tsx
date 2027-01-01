// The daemon's live keys (SSIDs, AP groups and their secrets, DHCP, logging, timers, Passpoint): edit, review the
// plan (POST /twag/live/plan), apply exactly what was reviewed. The whole YAML file is the advanced section.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, SlidersHorizontal, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import type { Echo, Live, LiveAP, LiveDoc, LiveSSID, Plan } from '@/lib/types'
import { Badge, Button, Callout, Card, CardHeader, Dialog, ErrorBox, Field, Input, PageActionBar, PageHeader, Select, Switch, Table, Td, Th } from '@/components/ui'
import { JobPanel, Loading, SectionLayout, title } from '@/components/common'
import { CodeEditor } from '@/components/monaco/editors'

type Section = 'ssids' | 'ap_groups' | 'dhcp' | 'logging' | 'timers' | 'passpoint'
const ACCESS = ['', 'auth_only', 'tunnel', 'vlan']
const num = (v: string) => (v === '' ? 0 : Math.max(0, Math.trunc(Number(v)) || 0))

function AccessSelect({ value, onChange }: { value?: string; onChange: (v: string) => void }) {
  return (
    <Select value={value ?? ''} onChange={(e) => onChange(e.target.value)} aria-label="Access mode">
      {ACCESS.map((a) => <option key={a} value={a}>{a ? title(a) : 'Default'}</option>)}
    </Select>
  )
}

export function ConfigPage() {
  const qc = useQueryClient()
  // Not polled while edited: the draft is kept over the document it started from.
  const q = useQuery({ queryKey: ['live'], queryFn: () => api.get<Live>('/twag/live'), refetchOnWindowFocus: false, staleTime: 5_000 })
  const [draft, setDraft] = useState<Partial<LiveDoc>>({})
  const [passText, setPassText] = useState<string | null>(null)
  const [plan, setPlan] = useState<{ plan: Plan; send: Record<string, unknown> } | null>(null)
  const [restart, setRestart] = useState(true)
  const [job, setJob] = useState('')

  const review = useMutation({
    mutationFn: async () => {
      const send: Record<string, unknown> = { ...draft }
      if (passText !== null) send.passpoint = JSON.parse(passText)
      return { plan: await api.post<Plan>('/twag/live/plan', { doc: send }), send }
    },
    onSuccess: setPlan,
  })
  const discard = () => {
    setDraft({})
    setPassText(null)
    review.reset()
  }
  const apply = useMutation({
    mutationFn: () => api.put<Plan>('/twag/live', { doc: plan!.send, plan_id: plan!.plan.plan_id, restart }),
    onSuccess: (r) => {
      setPlan(null)
      discard()
      setJob(r.restart_job_id ?? '')
      toast.success('Gateway config applied')
      void qc.invalidateQueries({ queryKey: ['live'] })
    },
  })

  if (!q.data) return <div className="p-6">{q.error ? <ErrorBox error={q.error} /> : <Loading />}</div>
  const doc: LiveDoc = { ...q.data.doc, ...draft }
  const set = <K extends Section>(k: K, v: LiveDoc[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const changed = Object.keys(draft).length + (passText !== null ? 1 : 0)

  const ssid = (i: number, p: Partial<LiveSSID>) => set('ssids', doc.ssids.map((s, j) => (j === i ? { ...s, ...p } : s)))
  const ap = (i: number, p: Partial<LiveAP>) => set('ap_groups', doc.ap_groups.map((a, j) => (j === i ? { ...a, ...p } : a)))
  const remove = (label: string, fn: () => void) => (
    <Button size="icon" variant="ghost" aria-label={label} onClick={fn}><Trash2 className="size-3.5" /></Button>
  )

  const ssids = (
    <Card>
      <CardHeader title="SSID Table" description="Which APN and access mode each SSID gets." actions={<Button size="sm" onClick={() => set('ssids', [...doc.ssids, { ssid: '', apn: '', wifi_mode: 'internet_via_epdg', vlan_id: 0, access_mode: '', ambr_uplink_kbps: 0, ambr_downlink_kbps: 0 }])}><Plus className="size-3.5" /> Add SSID</Button>} />
      <Table>
        <thead><tr><Th>SSID</Th><Th>APN</Th><Th>Wi-Fi Mode</Th><Th>Access Mode</Th><Th>VLAN</Th><Th>Uplink kbps</Th><Th>Downlink kbps</Th><Th /></tr></thead>
        <tbody>
          {doc.ssids.map((s, i) => (
            <tr key={i}>
              <Td><Input className="min-w-32" aria-label="SSID" value={s.ssid} onChange={(e) => ssid(i, { ssid: e.target.value })} /></Td>
              <Td><Input className="min-w-24" aria-label="APN" value={s.apn} onChange={(e) => ssid(i, { apn: e.target.value })} /></Td>
              <Td>
                <Select aria-label="Wi-Fi mode" value={s.wifi_mode ?? ''} onChange={(e) => ssid(i, { wifi_mode: e.target.value })}>
                  <option value="internet_via_epdg">Internet Via ePDG</option>
                  <option value="native_ims">Native IMS</option>
                </Select>
              </Td>
              <Td><AccessSelect value={s.access_mode} onChange={(v) => ssid(i, { access_mode: v })} /></Td>
              <Td><Input className="w-20" type="number" aria-label="VLAN" value={s.vlan_id} onChange={(e) => ssid(i, { vlan_id: num(e.target.value) })} /></Td>
              <Td><Input className="w-28" type="number" aria-label="Uplink kbps" value={s.ambr_uplink_kbps} onChange={(e) => ssid(i, { ambr_uplink_kbps: num(e.target.value) })} /></Td>
              <Td><Input className="w-28" type="number" aria-label="Downlink kbps" value={s.ambr_downlink_kbps} onChange={(e) => ssid(i, { ambr_downlink_kbps: num(e.target.value) })} /></Td>
              <Td>{remove('Remove SSID', () => set('ssids', doc.ssids.filter((_, j) => j !== i)))}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Card>
  )
  const aps = (
    <Card>
      <CardHeader title="Access Point Groups" description="RADIUS clients with a secret of their own. Secrets are never shown: leave empty to keep the current one." actions={<Button size="sm" onClick={() => set('ap_groups', [...doc.ap_groups, { name: '', source: '', secret: '', access_mode: '' }])}><Plus className="size-3.5" /> Add Group</Button>} />
      <Table>
        <thead><tr><Th>Name</Th><Th>Source Address Or Network</Th><Th>RADIUS Secret</Th><Th>Access Mode</Th><Th /></tr></thead>
        <tbody>
          {doc.ap_groups.map((a, i) => (
            <tr key={i}>
              <Td><Input aria-label="Name" value={a.name} onChange={(e) => ap(i, { name: e.target.value })} /></Td>
              <Td><Input className="mono" aria-label="Source" value={a.source} onChange={(e) => ap(i, { source: e.target.value })} /></Td>
              <Td><Input type="password" autoComplete="new-password" aria-label="Secret" placeholder={a.secret_set ? 'Unchanged' : 'Required'} value={a.secret ?? ''} onChange={(e) => ap(i, { secret: e.target.value })} /></Td>
              <Td><AccessSelect value={a.access_mode} onChange={(v) => ap(i, { access_mode: v })} /></Td>
              <Td>{remove('Remove group', () => set('ap_groups', doc.ap_groups.filter((_, j) => j !== i)))}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Card>
  )
  const general = (
    <Card>
      <CardHeader title="DHCP And Logging" />
      <div className="grid gap-4 p-4 sm:grid-cols-2">
        <label className="flex items-center gap-2 text-sm">
          <Switch label="DHCP option 120" checked={doc.dhcp.pcscf_option_120} onCheckedChange={(v) => set('dhcp', { pcscf_option_120: v })} />
          Send P-CSCF In DHCP Option 120
        </label>
        <Field label="Log Level">
          <Select value={doc.logging.level} onChange={(e) => set('logging', { level: e.target.value })}>
            {!doc.logging.level && <option value="">Default</option>}
            {['debug', 'info', 'warn', 'error'].map((l) => <option key={l} value={l}>{title(l)}</option>)}
          </Select>
        </Field>
      </div>
    </Card>
  )
  const echo = (k: 'control_echo' | 'user_echo', label: string) => {
    const e = doc.timers.s2a[k]
    const put = (p: Echo) => set('timers', { ...doc.timers, s2a: { ...doc.timers.s2a, [k]: { ...e, ...p } } })
    return (
      <div className="space-y-3">
        <label className="flex items-center gap-2 text-sm font-medium"><Switch label={label} checked={!!e.enabled} onCheckedChange={(v) => put({ enabled: v })} /> {label}</label>
        <div className="grid gap-3 sm:grid-cols-3">
          {(['interval_seconds', 'timeout_seconds', 'max_failures'] as const).map((f) => (
            <Field key={f} label={title(f)}><Input type="number" value={e[f] ?? ''} onChange={(ev) => put({ [f]: ev.target.value === '' ? undefined : num(ev.target.value) })} /></Field>
          ))}
        </div>
      </div>
    )
  }
  const timers = (
    <Card>
      <CardHeader title="S2a Echo Timers" description={doc.timers.note} />
      <div className="space-y-5 p-4">
        {echo('control_echo', 'Control Plane Echo')}
        {echo('user_echo', 'User Plane Echo')}
      </div>
    </Card>
  )
  const siteOwned = (
    <Card>
      <CardHeader title="Site-Owned Keys" description="Read only here. They change on Site Settings, then Apply." />
      <Table>
        <thead><tr><Th>Key</Th><Th>Value</Th><Th>Setting</Th></tr></thead>
        <tbody>
          {q.data.site.map((s) => (
            <tr key={s.key}>
              <Td className="mono">{s.key}</Td>
              <Td className="mono break-all">{JSON.stringify(s.value)}</Td>
              <Td><span className="mono">{s.setting}</span>{s.note && <span className="block text-xs text-fg-muted">{s.note}</span>}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Card>
  )

  const header = (
    <>
      <PageHeader icon={<SlidersHorizontal className="size-4.5" />} title="Gateway Config" description="Live keys of the gateway daemon. A change is reviewed, then applied." actions={q.data.restart_required?.length ? <Badge tone="warn">Restart Needed: Yes</Badge> : undefined} />
      <div className="mb-4 space-y-3">
        <ErrorBox error={review.error} />
        {job && <JobPanel id={job} />}
      </div>
    </>
  )
  return (
    <>
      <SectionLayout
        id="config"
        header={header}
        footer={
          <PageActionBar className="mt-0 px-4">
            <Badge tone={changed ? 'warn' : 'neutral'}>Changed Sections: {changed}</Badge>
            <Button variant="outline" disabled={!changed} onClick={discard}>Discard</Button>
            <Button variant="primary" disabled={!changed} loading={review.isPending} onClick={() => review.mutate()}>Review Changes</Button>
          </PageActionBar>
        }
        sections={[
          { id: 'ssids', label: 'SSID Table', content: ssids },
          { id: 'aps', label: 'Access Point Groups', content: aps },
          { id: 'general', label: 'DHCP And Logging', content: general },
          { id: 'timers', label: 'Timers', content: timers },
          { id: 'passpoint', label: 'Passpoint', content: <Passpoint value={passText ?? JSON.stringify(doc.passpoint, null, 2)} onChange={setPassText} /> },
          { id: 'site', label: 'Site-Owned Keys', content: siteOwned },
          { id: 'yaml', label: 'Advanced YAML', content: <RawYAML onJob={setJob} /> },
        ]}
      />
      <Dialog
        wide
        open={!!plan}
        onOpenChange={(v) => !v && setPlan(null)}
        title="Review Changes"
        footer={
          <>
            <label className="mr-auto flex items-center gap-2 text-sm"><input type="checkbox" checked={restart} onChange={(e) => setRestart(e.target.checked)} /> Restart the daemon if needed</label>
            <Button onClick={() => setPlan(null)}>Cancel</Button>
            <Button variant="primary" disabled={!plan?.plan.plan_id} loading={apply.isPending} onClick={() => apply.mutate()}>Apply</Button>
          </>
        }
      >
        {plan && <PlanView plan={plan.plan} />}
        <ErrorBox error={apply.error} className="mt-3" />
      </Dialog>
    </>
  )
}

function PlanView({ plan: p }: { plan: Plan }) {
  return (
    <div className="space-y-3 text-[13px]">
      {!p.valid && <Callout tone="err" title="The Gateway Refuses This">{p.error || JSON.stringify(p.errors)}</Callout>}
      {p.restart_required?.length ? <Callout tone="warn">Needs a restart: {p.restart_required.join(', ')}</Callout> : p.valid && <Callout tone="ok">Applies without a restart.</Callout>}
      {p.secrets_changed && <Callout tone="info">A secret changes (not shown).</Callout>}
      <pre className="mono max-h-80 overflow-auto rounded-md border border-line bg-surface-2 p-3 text-[12px]">{p.diff || 'No difference.'}</pre>
    </div>
  )
}

function Passpoint({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const q = useQuery({ queryKey: ['passpoint'], queryFn: () => api.get<{ realm?: string; warnings?: string[]; hostapd?: Record<string, unknown> }>('/twag/passpoint'), retry: false })
  return (
    <>
      <Card>
        <CardHeader title="Passpoint Section" description="JSON. Only feeds the profile generator: the gateway does not enforce it." />
        <div className="h-80"><CodeEditor path="passpoint.json" language="json" value={value} onChange={onChange} /></div>
      </Card>
      <Card>
        <CardHeader title="Computed hostapd Settings" />
        <div className="space-y-2 p-4">
          {q.data?.warnings?.map((w) => <Callout key={w} tone="warn">{w}</Callout>)}
          <ErrorBox error={q.error} />
          <pre className="mono overflow-auto text-[12px]">{q.data?.hostapd ? JSON.stringify(q.data.hostapd, null, 2) : ''}</pre>
        </div>
      </Card>
    </>
  )
}

function RawYAML({ onJob }: { onJob: (id: string) => void }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['twag-config'], queryFn: () => api.get<{ path: string; yaml: string }>('/twag/config'), refetchOnWindowFocus: false, retry: false })
  const [text, setText] = useState<string | null>(null)
  const review = useMutation({ mutationFn: () => api.post<Plan>('/twag/config/review', { yaml: text }) })
  const apply = useMutation({
    mutationFn: () => api.put<Plan>('/twag/config', { yaml: text, plan_id: review.data!.plan_id, restart: true }),
    onSuccess: (r) => {
      setText(null)
      review.reset()
      onJob(r.restart_job_id ?? '')
      toast.success('Config file applied')
      void qc.invalidateQueries({ queryKey: ['twag-config'] })
      void qc.invalidateQueries({ queryKey: ['live'] })
    },
  })
  if (!q.data) return q.error ? <ErrorBox error={q.error} /> : <Loading />
  return (
    <Card>
      <CardHeader title="Advanced YAML" description={`${q.data.path}. Secrets are masked; a masked value keeps the current secret.`} />
      <div className="h-[28rem]"><CodeEditor path="config.yaml" language="yaml" value={text ?? q.data.yaml} onChange={(v) => { setText(v); review.reset() }} /></div>
      <div className="space-y-3 border-t border-line p-3">
        {review.data && <PlanView plan={review.data} />}
        <ErrorBox error={review.error ?? apply.error} />
        <div className="flex gap-2">
          <Button variant="outline" disabled={text === null} onClick={() => { setText(null); review.reset() }}>Discard</Button>
          <Button disabled={text === null} loading={review.isPending} onClick={() => review.mutate()}>Review</Button>
          <Button variant="primary" disabled={!review.data?.plan_id} loading={apply.isPending} onClick={() => apply.mutate()}>Apply And Restart If Needed</Button>
        </div>
      </div>
    </Card>
  )
}
