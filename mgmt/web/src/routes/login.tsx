import { useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { api, errorMessage, setToken } from '@/lib/api'
import { fetchMe, meKey } from '@/lib/auth'
import { withBase, safeNavigatePath } from '@/lib/env'
import type { Owner } from '@/lib/types'
import { Button, Callout, ErrorBox, Field, Input } from '@/components/ui'
import { Logo, ThemeToggle } from '@/components/layout/AppShell'

export function LoginPage() {
  const qc = useQueryClient()
  const [value, setValue] = useState('')
  const [remember, setRemember] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  // The public part of the owner record: whether anyone owns this node yet.
  const pub = useQuery({ queryKey: ['owner-public'], queryFn: () => api.get<Owner>('/owner') })

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    setToken(value.trim(), remember)
    try {
      const me = await fetchMe()
      if (!me) throw new Error(pub.data?.owned === false ? 'This node has no owner yet.' : 'The owner token is wrong.')
      qc.setQueryData(meKey, me)
      const next = safeNavigatePath(new URLSearchParams(location.search).get('next'))
      window.location.assign(withBase(next && !next.startsWith('/login') ? next : '/'))
    } catch (err) {
      setToken('')
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-full flex-col items-center justify-center px-4 py-10">
      <div className="absolute top-3 right-3"><ThemeToggle /></div>
      <Logo large />
      <form onSubmit={submit} className="panel mt-6 w-full max-w-sm space-y-4 p-5">
        <h1 className="text-lg font-semibold">Sign In</h1>
        {pub.data?.owned === false && (
          <Callout tone="warn">
            This node has no owner. Claim it from EasyManager (on the node, <code className="mono">easyagw-api owner-code</code> prints the one-use code). The claim gives the owner token.
          </Callout>
        )}
        {pub.data?.manager_name && <Callout tone="info">Managed By: {pub.data.manager_name}</Callout>}
        <Field label="Owner Token" hint="The token the node issued to its owner when it was claimed (prefix eagw_).">
          <Input type="password" className="mono" autoComplete="current-password" autoFocus value={value} onChange={(e) => setValue(e.target.value)} />
        </Field>
        <label className="flex items-center gap-2 text-[13px] text-fg-muted">
          <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> Keep me signed in on this browser
        </label>
        {error && <ErrorBox error={new Error(error)} />}
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!value.trim()}>
          <KeyRound className="size-3.5" /> Sign In
        </Button>
      </form>
    </div>
  )
}
