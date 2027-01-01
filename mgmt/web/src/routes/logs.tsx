import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ScrollText } from 'lucide-react'
import { api, errorMessage, request } from '@/lib/api'
import type { Unit } from '@/lib/types'
import { Badge, Button, Card, ErrorBox, PageHeader, Select, Switch } from '@/components/ui'
import { Page } from '@/components/layout/AppShell'

const MAX_LINES = 5000

export function LogsPage() {
  const units = useQuery({ queryKey: ['services'], queryFn: () => api.get<{ units: Unit[] }>('/services') })
  const [unit, setUnit] = useState('easyagw.service')
  const [lines, setLines] = useState(200)
  const [since, setSince] = useState('')
  const [live, setLive] = useState(true)
  const [text, setText] = useState('')
  const [error, setError] = useState('')
  const [nonce, setNonce] = useState(0)
  const box = useRef<HTMLPreElement>(null)
  const follow = useRef(true)

  // The stream needs the bearer token, so it is read with fetch, not EventSource.
  useEffect(() => {
    const ctl = new AbortController()
    let timer: number | undefined
    setText('')
    setError('')
    const q = new URLSearchParams({ unit, lines: String(lines), ...(since ? { since } : {}) })
    void (async () => {
      try {
        const res = await request(`/logs${live ? '/stream' : ''}?${q}`, { signal: ctl.signal })
        if (!live) return setText(await res.text())
        const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader()
        for (;;) {
          const { value, done } = await reader.read()
          if (done) break
          setText((t) => {
            const all = (t + value).split('\n')
            return all.length > MAX_LINES ? all.slice(-MAX_LINES).join('\n') : all.join('\n')
          })
        }
        timer = window.setTimeout(() => setNonce((n) => n + 1), 2000)
      } catch (e) {
        if (ctl.signal.aborted) return
        setError(errorMessage(e))
        if (live) timer = window.setTimeout(() => setNonce((n) => n + 1), 5000)
      }
    })()
    return () => {
      ctl.abort()
      window.clearTimeout(timer)
    }
  }, [unit, lines, since, live, nonce])

  useEffect(() => {
    if (follow.current) box.current?.scrollTo(0, box.current.scrollHeight)
  }, [text])

  return (
    <Page wide>
      <PageHeader icon={<ScrollText className="size-4.5" />} title="Logs" description="The journal of the kit's units." actions={<Badge tone={live && !error ? 'ok' : 'neutral'}>Live: {live && !error ? 'On' : 'Off'}</Badge>} />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Select aria-label="Unit" value={unit} onChange={(e) => setUnit(e.target.value)}>
          {(units.data?.units.map((u) => u.name) ?? [unit]).map((u) => <option key={u} value={u}>{u}</option>)}
        </Select>
        <Select aria-label="Lines" value={lines} onChange={(e) => setLines(Number(e.target.value))}>
          {[100, 200, 500, 1000, 2000].map((n) => <option key={n} value={n}>{n} lines</option>)}
        </Select>
        <Select aria-label="Since" value={since} onChange={(e) => setSince(e.target.value)}>
          <option value="">Any time</option>
          {['15m', '1h', '6h', '1d', '7d'].map((s) => <option key={s} value={s}>Last {s}</option>)}
        </Select>
        <label className="flex items-center gap-2 text-sm"><Switch label="Follow live" checked={live} onCheckedChange={setLive} /> Follow Live</label>
        <Button variant="outline" size="sm" onClick={() => setNonce((n) => n + 1)}>Reload</Button>
      </div>
      {error && <ErrorBox error={new Error(error)} className="mb-3" />}
      <Card>
        <pre
          ref={box}
          onScroll={(e) => {
            const b = e.currentTarget
            follow.current = b.scrollHeight - b.scrollTop - b.clientHeight < 40
          }}
          className="mono h-[calc(100dvh-18rem)] min-h-64 overflow-auto p-3 text-[12px] whitespace-pre-wrap"
        >
          {text || 'No lines yet.'}
        </pre>
      </Card>
    </Page>
  )
}
