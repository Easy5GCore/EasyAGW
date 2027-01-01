// The API's own certificate (stage, acknowledge the pin, activate) and the RadSec certificates (stage, activate).
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import type { Radsec, RadsecCert, TLSView } from '@/lib/types'
import { Button, Callout, Card, CardHeader, Confirm, ErrorBox, Field, Input, PageHeader, Segmented, Textarea } from '@/components/ui'
import { Fact, JobPanel, Loading, SectionLayout } from '@/components/common'
import { fmtTime } from '@/lib/utils'

const words = (s: string) => s.split(/[\s,]+/).filter(Boolean)

interface ServerIn { source: 'issue' | 'upload'; names: string; ips: string; certificate: string; key: string }
const emptyServer: ServerIn = { source: 'issue', names: '', ips: '', certificate: '', key: '' }
const serverBody = (v: ServerIn) => (v.source === 'issue' ? { source: 'issue', dns_names: words(v.names), ips: words(v.ips) } : { source: 'upload', certificate: v.certificate, key: v.key })

function ServerForm({ value: v, onChange }: { value: ServerIn; onChange: (v: ServerIn) => void }) {
  return (
    <div className="space-y-3">
      <Segmented value={v.source} onChange={(source) => onChange({ ...v, source })} options={[{ value: 'issue', label: 'Issue Self-Signed' }, { value: 'upload', label: 'Upload' }]} />
      {v.source === 'issue' ? (
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="DNS Names" hint="Space separated. Empty: the defaults."><Input className="mono" value={v.names} onChange={(e) => onChange({ ...v, names: e.target.value })} /></Field>
          <Field label="IP Addresses" hint="Space separated."><Input className="mono" value={v.ips} onChange={(e) => onChange({ ...v, ips: e.target.value })} /></Field>
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Certificate Chain (PEM)"><Textarea rows={6} className="mono text-[12px]" value={v.certificate} onChange={(e) => onChange({ ...v, certificate: e.target.value })} /></Field>
          <Field label="Private Key (PEM)"><Textarea rows={6} className="mono text-[12px]" value={v.key} onChange={(e) => onChange({ ...v, key: e.target.value })} /></Field>
        </div>
      )}
    </div>
  )
}

function ApiTLS() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['tls'], queryFn: () => api.get<TLSView>('/tls'), refetchInterval: 5_000 })
  const [server, setServer] = useState(emptyServer)
  const [confirm, setConfirm] = useState(false)
  const done = () => void qc.invalidateQueries({ queryKey: ['tls'] })
  const stage = useMutation({ mutationFn: () => api.post('/tls/stage', serverBody(server)), onSuccess: done })
  const drop = useMutation({ mutationFn: () => api.del('/tls/stage'), onSuccess: done })
  const ack = useMutation({ mutationFn: () => api.post('/owner/pins/ack', { spki: q.data!.staged!.spki }), onSuccess: done })
  const go = useMutation({
    mutationFn: () => api.post('/tls/activate', { spki: q.data!.staged!.spki }),
    onSuccess: () => { setConfirm(false); toast.success('Certificate activated'); done() },
  })
  if (!q.data) return q.error ? <ErrorBox error={q.error} /> : <Loading />
  const { certificate: c, staged } = q.data
  const acked = !staged?.key_changed || !!staged?.acks?.owner
  return (
    <>
      <Card>
        <CardHeader title="Certificate In Use" />
        <div className="space-y-2 p-4">
          <Fact label="Subject" value={c.subject} />
          <Fact label="Names" value={[...c.dns_names, ...c.ips].join(', ') || 'None'} />
          <Fact label="Expires" value={fmtTime(c.not_after)} />
          <Fact label="Fingerprint" value={<span className="mono text-[12px] break-all">{c.fingerprint}</span>} />
        </div>
      </Card>
      {staged ? (
        <Card>
          <CardHeader title="Staged Certificate" />
          <div className="space-y-2 p-4">
            <Fact label="Fingerprint" value={<span className="mono text-[12px] break-all">{staged.fingerprint}</span>} />
            <Fact label="Key Changed" value={staged.key_changed ? 'Yes' : 'No'} />
            <Fact label="Pin Acknowledged" value={acked ? 'Yes' : 'No'} tone={acked ? 'ok' : 'err'} />
            {staged.key_changed && <Callout tone="warn">Anything that pinned the old key stops trusting this node until it pins the new one. EasyManager must record the pin before activation.</Callout>}
            <div className="flex flex-wrap gap-2 pt-2">
              {!acked && <Button loading={ack.isPending} onClick={() => ack.mutate()}>Acknowledge The Pin</Button>}
              <Button variant="primary" disabled={!acked} onClick={() => setConfirm(true)}>Activate</Button>
              <Button variant="outline" loading={drop.isPending} onClick={() => drop.mutate()}>Discard</Button>
            </div>
            <ErrorBox error={ack.error ?? go.error ?? drop.error} />
          </div>
        </Card>
      ) : (
        <Card>
          <CardHeader title="Stage A New Certificate" />
          <div className="space-y-3 p-4">
            <ServerForm value={server} onChange={setServer} />
            <Button variant="primary" loading={stage.isPending} onClick={() => stage.mutate()}>Stage</Button>
            <ErrorBox error={stage.error} />
          </div>
        </Card>
      )}
      <Confirm open={confirm} onOpenChange={setConfirm} title="Activate The Staged Certificate?" confirmLabel="Activate" loading={go.isPending} onConfirm={() => go.mutate()}>
        Your browser may ask you to trust the new certificate.
      </Confirm>
    </>
  )
}

function CertFacts({ c }: { c: RadsecCert }) {
  return (
    <div className="space-y-1.5">
      <Fact label="Subject" value={c.subject} />
      <Fact label="Days Left" value={c.days_left} tone={c.days_left > 30 ? 'ok' : 'err'} />
      <Fact label="Fingerprint" value={<span className="mono text-[12px] break-all">{c.fingerprint}</span>} />
    </div>
  )
}

function RadSec() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['radsec'], queryFn: () => api.get<Radsec>('/radsec'), refetchInterval: 5_000 })
  const [withServer, setWithServer] = useState(false)
  const [server, setServer] = useState(emptyServer)
  const [ca, setCA] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [job, setJob] = useState('')
  const done = () => void qc.invalidateQueries({ queryKey: ['radsec'] })
  const stage = useMutation({
    mutationFn: () => api.post('/radsec/stage', { ...(withServer ? { server: serverBody(server) } : {}), ...(ca.trim() ? { client_ca: ca } : {}) }),
    onSuccess: done,
  })
  const drop = useMutation({ mutationFn: () => api.del('/radsec/stage'), onSuccess: done })
  const go = useMutation({
    mutationFn: () => api.post<{ job_id: string }>('/radsec/activate', { server_fingerprint: q.data!.staged?.server?.fingerprint ?? '' }),
    onSuccess: (r) => { setConfirm(false); setJob(r.job_id); done() },
  })
  if (!q.data) return q.error ? <ErrorBox error={q.error} /> : <Loading />
  const r = q.data
  return (
    <>
      <Card>
        <CardHeader title="In Use" description="RadSec is turned on in Site Settings." />
        <div className="space-y-3 p-4">
          <Fact label="RadSec" value={r.enabled ? 'On' : 'Off'} tone={r.enabled ? 'ok' : 'neutral'} />
          <Fact label="Listen" value={r.listen} />
          <Fact label="Client Certificate Required" value={r.require_client_cert ? 'Yes' : 'No'} tone={r.require_client_cert ? 'ok' : 'err'} />
          <div className="font-medium">Server Certificate</div>
          {r.server.certificate ? <CertFacts c={r.server.certificate} /> : <p className="text-sm text-fg-muted">{r.server.error || 'Not present.'}</p>}
          <div className="font-medium">Client CA</div>
          {r.client_ca.certificates.length ? r.client_ca.certificates.map((c) => <CertFacts key={c.fingerprint} c={c} />) : <p className="text-sm text-fg-muted">{r.client_ca.error || 'Not present.'}</p>}
        </div>
      </Card>
      {r.staged && (
        <Card>
          <CardHeader title="Staged" />
          <div className="space-y-3 p-4">
            {r.staged.warnings.map((w) => <Callout key={w} tone="warn">{w}</Callout>)}
            {r.staged.server && <CertFacts c={r.staged.server} />}
            {r.staged.client_ca?.map((c) => <CertFacts key={c.fingerprint} c={c} />)}
            <div className="flex gap-2">
              <Button variant="primary" onClick={() => setConfirm(true)}>Activate</Button>
              <Button variant="outline" loading={drop.isPending} onClick={() => drop.mutate()}>Discard</Button>
            </div>
            <ErrorBox error={go.error ?? drop.error} />
          </div>
        </Card>
      )}
      <Card>
        <CardHeader title="Stage New Certificates" />
        <div className="space-y-3 p-4">
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={withServer} onChange={(e) => setWithServer(e.target.checked)} /> New server certificate</label>
          {withServer && <ServerForm value={server} onChange={setServer} />}
          <Field label="Client CA Bundle (PEM)" hint="The CA that signed the access points' certificates."><Textarea rows={5} className="mono text-[12px]" value={ca} onChange={(e) => setCA(e.target.value)} /></Field>
          <Button variant="primary" disabled={!withServer && !ca.trim()} loading={stage.isPending} onClick={() => stage.mutate()}>Stage</Button>
          <ErrorBox error={stage.error} />
        </div>
      </Card>
      {job && <JobPanel id={job} />}
      <Confirm open={confirm} onOpenChange={setConfirm} title="Activate The Staged Certificates?" confirmLabel="Activate" loading={go.isPending} onConfirm={() => go.mutate()}>
        The gateway daemon restarts when RadSec is on.
      </Confirm>
    </>
  )
}

export function CertificatesPage() {
  return (
    <SectionLayout
      id="certificates"
      header={<PageHeader icon={<ShieldCheck className="size-4.5" />} title="Certificates" description="The management API's certificate and RADIUS over TLS." />}
      sections={[
        { id: 'tls', label: 'Management TLS', content: <ApiTLS /> },
        { id: 'radsec', label: 'RadSec', content: <RadSec /> },
      ]}
    />
  )
}
