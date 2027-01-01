// Pairing two nodes with a one-time join code, ported from EasyIMS (components/ha/HAPairing.tsx). easyagw-api
// differs: GET /ha/pairing answers only the session, so the join code shows from the answer that made it, and the
// joining side follows GET /ha/pairing/progress.
import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Link2, Play, RefreshCw, ShieldCheck, X } from 'lucide-react'
import { api } from '@/lib/api'
import type { HAOffer, HASession, Progress, Status, Settings } from '@/lib/types'
import { useNow } from '@/lib/hooks'
import { ADDR_KEYS, STAGE_TEXT, countdown, fingerprintsMatch, formatCode, normCode, normFingerprint, pairFormErrors, type AddrSet, type PairForm } from '@/lib/hapage'
import { Badge, Button, Callout, Card, CardHeader, Confirm, ErrorBox, Field, Input, Segmented } from '@/components/ui'
import { Loading, title } from '@/components/common'

const LABELS: Record<keyof AddrSet, string> = { management: 'Management', transit: 'Transit', loopback: 'Loopback (Router ID)', link: 'Pair Link Address' }

export function Fingerprint({ fp }: { fp: string }) {
  const parts = (normFingerprint(fp) || fp).split(':')
  const half = Math.ceil(parts.length / 2)
  return (
    <span className="mono inline-block text-[12px] leading-5 break-all">
      {parts.slice(0, half).join(':')}
      <br />
      {parts.slice(half).join(':')}
    </span>
  )
}

export function ProgressSteps({ progress }: { progress: Progress }) {
  return (
    <ul className="space-y-1">
      {progress.steps.map((s) => (
        <li key={s.name} className="flex items-start gap-2 text-[13px]">
          <Badge tone={s.state === 'done' ? 'ok' : s.state === 'failed' ? 'err' : s.state === 'running' ? 'info' : 'neutral'}>{title(s.state)}</Badge>
          <span className="min-w-0">{s.name}</span>
        </li>
      ))}
    </ul>
  )
}

export function HAPairingView({ paired, role, status }: { paired: boolean; role: string; status: Status | undefined }) {
  const q = useQuery({ queryKey: ['ha-pairing'], queryFn: () => api.get<{ session?: HASession }>('/ha/pairing'), refetchInterval: 2_000 })
  const progress = useQuery({ queryKey: ['ha-progress'], queryFn: () => api.get<Progress>('/ha/pairing/progress'), refetchInterval: 2_000 })
  const [chosen, setMode] = useState<'make' | 'join'>()
  if (!q.data) return q.error ? <ErrorBox error={q.error} /> : <Loading />
  const session = q.data.session
  const join = progress.data && progress.data.state !== 'idle' ? progress.data : undefined
  const mode = chosen ?? (join ? 'join' : 'make')
  return (
    <div className="space-y-4">
      {session && <SessionView session={session} />}
      {!session && !paired && (
        <>
          <div className="flex justify-center">
            <Segmented value={mode} onChange={setMode} options={[{ value: 'make', label: 'Make A Pair (This Node Is Node A)' }, { value: 'join', label: 'Join A Pair As Standby (Node B)' }]} />
          </div>
          {mode === 'make' ? <MakePair mode="pair" status={status} /> : <JoinPanel />}
        </>
      )}
      {!session && paired && role === 'active' && <MakePair mode="replace" status={status} />}
      {!session && paired && role !== 'active' && <Callout tone="info">This node is part of a pair. Pairing actions run on the active node.</Callout>}
      {join && (
        <Card>
          <CardHeader title="Joining The Pair" description="The steps of the join on this node." actions={<Badge tone={join.state === 'failed' ? 'err' : join.state === 'done' ? 'ok' : 'info'}>{title(join.state)}</Badge>} />
          <div className="space-y-2 px-4 py-3">
            <ProgressSteps progress={join} />
            {join.error && <Callout tone="err">{join.error}. Resume it from the other node with Retry.</Callout>}
          </div>
        </Card>
      )}
    </div>
  )
}

function JoinPanel() {
  const qc = useQueryClient()
  const now = useNow()
  const [offer, setOffer] = useState<HAOffer | null>(null)
  const make = useMutation({ mutationFn: () => api.post<HAOffer>('/ha/pairing/offer'), onSuccess: setOffer })
  const cancel = useMutation({
    mutationFn: () => api.del('/ha/pairing/offer'),
    onSuccess: () => {
      setOffer(null)
      void qc.invalidateQueries({ queryKey: ['ha-progress'] })
    },
  })
  const live = offer && Date.parse(offer.expires) > now
  return (
    <Card>
      <CardHeader title="Join A Pair As Standby" description="For a freshly installed node: it becomes node b. Its configuration and data are replaced by the pair's." />
      <div className="space-y-4 px-4 py-3 text-[13px]">
        {live && offer.code ? (
          <div className="rounded-lg border-2 border-accent/50 bg-accent-soft/40 p-4 text-center">
            <div className="text-[12px] text-fg-muted">One-Time Join Code</div>
            <div className="mono mt-1 text-xl font-semibold tracking-wider break-all sm:text-2xl">{formatCode(offer.code)}</div>
            <div className="mt-1 text-[12px] text-fg-muted">
              Expires In: <span className="mono">{countdown(offer.expires, now)}</span> (shown once: enter it on the other node)
            </div>
            <div className="mt-3 text-[12px] text-fg-muted">This Node's Certificate Fingerprint (SHA-256):</div>
            <Fingerprint fp={offer.fingerprint} />
          </div>
        ) : null}
        <ul className="list-disc space-y-0.5 pl-5 text-[12px] text-fg-muted">
          <li>On the node the pair is made from, open High Availability, Pairing, Make A Pair and enter this node's address, the fingerprint and the code.</li>
          <li>Compare the fingerprint there with the one here, character by character: it keeps a third machine out.</li>
          <li>The code is valid 15 minutes, used once and burnt after five wrong attempts.</li>
        </ul>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" loading={make.isPending} onClick={() => make.mutate()}>
            <KeyRound className="size-3.5" /> {live ? 'Make A New Code' : 'Make A Join Code'}
          </Button>
          <Button variant="outline" loading={cancel.isPending} onClick={() => cancel.mutate()}>
            <X className="size-3.5" /> Cancel The Code
          </Button>
        </div>
        <ErrorBox error={make.error ?? cancel.error} />
      </div>
    </Card>
  )
}

const emptyAddr = (): AddrSet => ({ management: '', transit: '', loopback: '', link: '' })
const trimAll = (a: AddrSet): AddrSet => ({ management: a.management.trim(), transit: a.transit.trim(), loopback: a.loopback.trim(), link: a.link.trim() })

function AddrFields({ side, value, onChange, errors }: { side: 'own' | 'peer'; value: AddrSet; onChange: (v: AddrSet) => void; errors: Record<string, string> }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {ADDR_KEYS.map((k) => (
        <Field key={k} label={LABELS[k]} error={value[k] ? errors[`${side}.${k}`] : undefined}>
          <Input className="mono" value={value[k]} onChange={(e) => onChange({ ...value, [k]: e.target.value })} />
        </Field>
      ))}
    </div>
  )
}

function MakePair({ mode, status }: { mode: 'pair' | 'replace'; status: Status | undefined }) {
  const qc = useQueryClient()
  const [step, setStep] = useState(0)
  const [f, setF] = useState<PairForm>(() => ({ peer_address: '', fingerprint: '', code: '', upstream_rid: '', own: emptyAddr(), peer: emptyAddr() }))
  // This node's own addresses, from its site settings.
  const site = useQuery({ queryKey: ['settings'], queryFn: () => api.get<Settings>('/settings'), retry: false })
  const own: AddrSet = {
    management: f.own.management || status?.node.management || '',
    transit: f.own.transit || site.data?.values.TRANSIT_IP || '',
    loopback: f.own.loopback || site.data?.values.NODE_LOOPBACK || '',
    link: f.own.link,
  }
  const peer = { ...f.peer, management: f.peer.management || f.peer_address.trim() }
  const form = { ...f, own, peer }
  const errors = pairFormErrors(form, mode)
  const cert = useMutation({ mutationFn: () => api.get<{ fingerprint: string; subject: string }>(`/ha/pairing/peer-certificate?address=${encodeURIComponent(f.peer_address.trim())}`) })
  const read = cert.data?.fingerprint ?? ''
  const matches = read && normFingerprint(f.fingerprint) ? fingerprintsMatch(read, f.fingerprint) : null
  const start = useMutation({
    mutationFn: () =>
      api.post<HASession>('/ha/pairing/session', {
        mode,
        peer_address: f.peer_address.trim(),
        fingerprint: normFingerprint(f.fingerprint),
        code: normCode(f.code),
        ...(mode === 'pair' ? { upstream_rid: f.upstream_rid.trim(), own: { id: '', hostname: '', ...trimAll(own) }, peer: { id: '', hostname: '', ...trimAll(peer) } } : {}),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['ha-pairing'] }),
  })
  const step1Ok = !errors.peer_address && !errors.fingerprint && !errors.code && matches !== false
  const step2Ok = mode === 'replace' || Object.keys(errors).length === 0
  const steps = mode === 'pair' ? ['The Joining Node', 'Addresses', 'Check'] : ['The Replacement Node', 'Check']
  const last = steps.length - 1
  let body: ReactNode
  if (step === 0) {
    body = (
      <>
        <p className="text-fg-muted">On the joining node: High Availability, Pairing, Join A Pair As Standby, Make A Join Code. It shows its fingerprint and the code.</p>
        <Field label="The Joining Node's Management Address" error={f.peer_address ? errors.peer_address : undefined}>
          <div className="flex gap-2">
            <Input className="mono" value={f.peer_address} placeholder="198.51.100.11" onChange={(e) => { cert.reset(); setF({ ...f, peer_address: e.target.value }) }} />
            <Button variant="outline" disabled={!!errors.peer_address} loading={cert.isPending} onClick={() => cert.mutate()}>
              <ShieldCheck className="size-3.5" /> Read Its Certificate
            </Button>
          </div>
        </Field>
        <ErrorBox error={cert.error} />
        {read && (
          <div className="rounded-md border border-line p-3">
            <div className="text-[12px] text-fg-muted">Fingerprint of the certificate at {f.peer_address.trim()} ({cert.data?.subject || 'no subject'}):</div>
            <Fingerprint fp={read} />
          </div>
        )}
        <Field label="Fingerprint Shown On The Joining Node" error={f.fingerprint ? errors.fingerprint : undefined}>
          <Input className="mono" value={f.fingerprint} onChange={(e) => setF({ ...f, fingerprint: e.target.value })} />
        </Field>
        {matches === true && <Callout tone="ok">The certificate at that address has the fingerprint the joining node shows.</Callout>}
        {matches === false && <Callout tone="err">The certificate at that address does not have the fingerprint the joining node shows. Do not go on: another machine may answer at that address.</Callout>}
        <Field label="Join Code" error={f.code ? errors.code : undefined} hint="20 letters and digits; dashes optional.">
          <Input className="mono tracking-wider" value={f.code} autoComplete="off" onChange={(e) => setF({ ...f, code: e.target.value })} />
        </Field>
      </>
    )
  } else if (mode === 'pair' && step === 1) {
    body = (
      <>
        <Field label="Upstream Router ID" error={f.upstream_rid ? errors.upstream_rid : undefined} hint="The router both nodes attach to.">
          <Input className="mono" value={f.upstream_rid} placeholder="198.51.100.1" onChange={(e) => setF({ ...f, upstream_rid: e.target.value })} />
        </Field>
        <div>
          <div className="mb-2 font-medium">This Node (Node A)</div>
          <AddrFields side="own" value={own} onChange={(v) => setF({ ...f, own: v })} errors={errors} />
        </div>
        <div>
          <div className="mb-2 font-medium">The Joining Node (Node B)</div>
          <AddrFields side="peer" value={peer} onChange={(v) => setF({ ...f, peer: v })} errors={errors} />
        </div>
      </>
    )
  } else {
    body = (
      <>
        <p>The check greets the joining node over HTTPS pinned to the fingerprint, proves the code without sending it, and runs every step as a dry run. Nothing changes on either node.</p>
        <dl className="grid gap-x-4 gap-y-1 text-[12px] sm:grid-cols-[10rem_1fr]">
          <dt className="text-fg-muted">Joining Node</dt>
          <dd className="mono">{f.peer_address}</dd>
          <dt className="text-fg-muted">Fingerprint</dt>
          <dd><Fingerprint fp={f.fingerprint} /></dd>
          {mode === 'pair' && (
            <>
              <dt className="text-fg-muted">Upstream Router</dt>
              <dd className="mono">{f.upstream_rid}</dd>
            </>
          )}
        </dl>
        <ErrorBox error={start.error} />
      </>
    )
  }
  return (
    <Card>
      <CardHeader
        title={mode === 'pair' ? 'Make A Pair' : 'Replace The Failed Peer'}
        description={mode === 'pair' ? 'This node becomes node a and keeps serving; the joining node becomes its standby. Nothing changes until you confirm the checked plan.' : "A freshly installed node takes the failed node's place. Power the failed node off first."}
      />
      <div className="border-b border-line px-4 py-2">
        <ol className="flex flex-wrap gap-x-4 gap-y-1 text-[12px]">
          {steps.map((s, i) => (
            <li key={s} className={i === step ? 'font-semibold text-fg' : 'text-fg-muted'}>{i + 1}. {s}</li>
          ))}
        </ol>
      </div>
      <div className="space-y-4 px-4 py-4 text-[13px]">
        {body}
        <div className="flex flex-wrap justify-between gap-2 border-t border-line pt-3">
          <Button variant="outline" disabled={step === 0} onClick={() => setStep(step - 1)}>Back</Button>
          {step < last ? (
            <Button variant="primary" disabled={(step === 0 && !step1Ok) || (step === 1 && !step2Ok)} onClick={() => setStep(step + 1)}>Next</Button>
          ) : (
            <Button variant="primary" loading={start.isPending} disabled={!step1Ok || !step2Ok} onClick={() => start.mutate()}>
              <Link2 className="size-3.5" /> Check The Pairing
            </Button>
          )}
        </div>
      </div>
    </Card>
  )
}

function SessionView({ session: s }: { session: HASession }) {
  const qc = useQueryClient()
  const [confirm, setConfirm] = useState(false)
  const done = () => void qc.invalidateQueries({ queryKey: ['ha-pairing'] })
  const run = useMutation({ mutationFn: () => api.post('/ha/pairing/session/confirm'), onSuccess: () => { setConfirm(false); done() } })
  const retry = useMutation({ mutationFn: () => api.post('/ha/pairing/session/retry'), onSuccess: done })
  const cancel = useMutation({ mutationFn: () => api.del('/ha/pairing/session'), onSuccess: done })
  const block = s.checks.find((c) => !c.ok && !c.warning)
  const tone = s.phase === 'done' ? 'ok' : s.phase === 'failed' ? 'err' : s.phase === 'running' ? 'info' : 'neutral'
  return (
    <Card>
      <CardHeader title="Pairing Session" description={<>With <span className="mono">{s.peer_address}</span></>} actions={<Badge tone={tone}>{s.phase === 'checked' ? 'Checked, Not Started' : title(s.phase)}</Badge>} />
      <div className="space-y-4 px-4 py-3 text-[13px]">
        {s.phase === 'running' && s.stage && <p>Now: {STAGE_TEXT[s.stage] ?? s.stage}.</p>}
        {s.phase === 'failed' && <Callout tone="err">Stopped while {STAGE_TEXT[s.stage] ?? s.stage}: {s.error}. Fix the cause and retry: it goes on from there.</Callout>}
        {s.phase === 'done' && <Callout tone="ok">The pair is made. The joining node is the standby.</Callout>}
        {s.checks.length > 0 && (
          <div>
            <div className="mb-1.5 font-medium">Pre-Checks</div>
            <ul className="space-y-1">
              {s.checks.map((c) => (
                <li key={c.name} className="flex gap-2">
                  <Badge tone={c.ok ? 'ok' : c.warning ? 'warn' : 'err'}>{c.ok ? 'OK' : c.warning ? 'Warning' : 'Failed'}</Badge>
                  <span className="min-w-0">
                    {c.name}
                    {c.detail && <span className="block text-[12px] break-words text-fg-muted">{c.detail}</span>}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
        <ErrorBox error={run.error ?? retry.error ?? cancel.error} />
        <div className="flex flex-wrap gap-2 border-t border-line pt-3">
          {s.phase === 'checked' && (
            <Button variant="primary" disabled={!!block} title={block ? `${block.name}: ${block.detail}` : undefined} onClick={() => setConfirm(true)}>
              <Play className="size-3.5" /> Start
            </Button>
          )}
          {s.phase === 'failed' && (
            <Button variant="primary" loading={retry.isPending} onClick={() => retry.mutate()}>
              <RefreshCw className="size-3.5" /> Retry
            </Button>
          )}
          {s.phase !== 'running' && (
            <Button variant="outline" loading={cancel.isPending} onClick={() => cancel.mutate()}>{s.phase === 'done' ? 'Close' : 'Cancel'}</Button>
          )}
        </div>
      </div>
      <Confirm open={confirm} onOpenChange={setConfirm} title="Start The Pairing?" confirmLabel="Start" loading={run.isPending} onConfirm={() => run.mutate()}>
        This node keeps serving. It sends the sealed pair bundle to <span className="mono">{s.peer_address}</span>; that node's configuration and data are replaced by the pair's and it becomes the standby.
      </Confirm>
    </Card>
  )
}
