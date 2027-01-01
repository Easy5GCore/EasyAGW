import { useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { api, errorMessage, setToken } from '@/lib/api'
import { fetchMe, meKey } from '@/lib/auth'
import { withBase, safeNavigatePath } from '@/lib/env'
import type { Me, Owner } from '@/lib/types'
import { Button, Callout, ErrorBox, Field, Input } from '@/components/ui'
import { Logo, ThemeToggle } from '@/components/layout/AppShell'

type loginOut = { status: string; token: string; me: Me }

export function LoginPage() {
  const qc = useQueryClient()
  const [mode, setMode] = useState<'password' | 'token'>('password')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [token, setTokenValue] = useState('')
  const [remember, setRemember] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  // The public part of the owner record: whether EasyManager owns this node.
  const pub = useQuery({ queryKey: ['owner-public'], queryFn: () => api.get<Owner>('/owner') })

  const done = (me: Me) => {
    qc.setQueryData(meKey, me)
    const next = safeNavigatePath(new URLSearchParams(location.search).get('next'))
    window.location.assign(withBase(next && !next.startsWith('/login') ? next : '/'))
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      if (mode === 'password') {
        const out = await api.post<loginOut>('/auth/login', { username: username.trim(), password })
        setToken(out.token, remember)
        done(out.me)
      } else {
        setToken(token.trim(), remember)
        const me = await fetchMe()
        if (!me) throw new Error('The owner token is wrong.')
        done(me)
      }
    } catch (err) {
      setToken('')
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  const canSubmit = mode === 'password' ? !!(username.trim() && password) : !!token.trim()

  return (
    <div className="flex min-h-full flex-col items-center justify-center px-4 py-10">
      <div className="absolute top-3 right-3"><ThemeToggle /></div>
      <Logo large />
      <form onSubmit={submit} className="panel mt-6 w-full max-w-sm space-y-4 p-5">
        <h1 className="text-lg font-semibold">Sign In</h1>
        {pub.data?.manager_name && <Callout tone="info">Managed By: {pub.data.manager_name}</Callout>}

        {mode === 'password' ? (
          <>
            <Field label="Username">
              <Input autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} />
            </Field>
            <Field label="Password">
              <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
          </>
        ) : (
          <Field label="Owner Token" hint="The token the node issued to its owner when it was claimed (prefix eagw_). For EasyManager and automation.">
            <Input type="password" className="mono" autoComplete="current-password" autoFocus value={token} onChange={(e) => setTokenValue(e.target.value)} />
          </Field>
        )}

        <label className="flex items-center gap-2 text-[13px] text-fg-muted">
          <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> Keep me signed in on this browser
        </label>
        {error && <ErrorBox error={new Error(error)} />}
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!canSubmit}>
          <KeyRound className="size-3.5" /> Sign In
        </Button>
        <button
          type="button"
          className="w-full text-center text-[13px] text-fg-muted hover:text-fg"
          onClick={() => { setError(''); setMode(mode === 'password' ? 'token' : 'password') }}
        >
          {mode === 'password' ? 'Sign in with an owner token instead' : 'Sign in with a username and password'}
        </button>
      </form>
    </div>
  )
}
