import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Users, Plus, Trash2, KeyRound } from 'lucide-react'
import { api, ApiError } from '@/lib/api'
import { useMe } from '@/lib/auth'
import { Button, Callout, Card, CardHeader, Confirm, ErrorBox, Field, Input, PageHeader, Select, Table, Td, Th } from '@/components/ui'
import { Fact, Loading } from '@/components/common'
import { Page } from '@/components/layout/AppShell'
import { fmtTime } from '@/lib/utils'

interface AccountRow {
  username: string
  role: string
  disabled: boolean
  must_change: boolean
  created: string
  password_at: string
}

const ROLES = ['admin', 'operator', 'viewer']

export function UsersPage() {
  const qc = useQueryClient()
  const { data: me } = useMe()
  const q = useQuery({ queryKey: ['users'], queryFn: () => api.get<{ users: AccountRow[] }>('/users'), retry: false })
  const refresh = () => qc.invalidateQueries({ queryKey: ['users'] })

  const [name, setName] = useState('')
  const [pw, setPw] = useState('')
  const [role, setRole] = useState('operator')
  const add = useMutation({
    mutationFn: () => api.post('/users', { username: name.trim(), password: pw, role }),
    onSuccess: () => {
      setName('')
      setPw('')
      setRole('operator')
      refresh()
    },
  })

  const patch = useMutation({
    mutationFn: (v: { name: string; body: Record<string, unknown> }) => api.patch(`/users/${encodeURIComponent(v.name)}`, v.body),
    onSuccess: refresh,
  })
  const [del, setDel] = useState('')
  const remove = useMutation({
    mutationFn: (n: string) => api.del(`/users/${encodeURIComponent(n)}`),
    onSuccess: () => {
      setDel('')
      refresh()
    },
  })
  const [reset, setReset] = useState<{ name: string; pw: string } | null>(null)

  if (q.error instanceof ApiError && q.error.status === 403) {
    return (
      <Page>
        <PageHeader icon={<Users className="size-4.5" />} title="Accounts" description="People who can sign in to this node." />
        <Callout tone="warn" title="Administrators only">Only an administrator may manage accounts.</Callout>
      </Page>
    )
  }

  const rows = q.data?.users ?? []

  return (
    <Page>
      <PageHeader icon={<Users className="size-4.5" />} title="Accounts" description="People who can sign in to this node's web UI. The owner token (EasyManager, automation) is separate." />
      <ErrorBox error={q.error} className="mb-4" />
      {!q.data ? (
        !q.error && <Loading />
      ) : (
        <div className="space-y-4">
          <Card>
            <CardHeader title="Add An Account" />
            <form
              className="grid gap-3 p-4 sm:grid-cols-[1fr_1fr_auto_auto] sm:items-end"
              onSubmit={(e) => {
                e.preventDefault()
                if (name.trim() && pw.length >= 12) add.mutate()
              }}
            >
              <Field label="Username">
                <Input value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />
              </Field>
              <Field label="Password" hint="At least 12 characters.">
                <Input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
              </Field>
              <Field label="Role">
                <Select value={role} onChange={(e) => setRole(e.target.value)}>
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </Select>
              </Field>
              <Button type="submit" variant="primary" loading={add.isPending} disabled={!name.trim() || pw.length < 12}>
                <Plus className="size-3.5" /> Add
              </Button>
            </form>
            <div className="px-4 pb-4">
              <ErrorBox error={add.error} />
            </div>
          </Card>

          <Card>
            <CardHeader title={`Accounts (${rows.length})`} />
            <Table>
              <thead>
                <tr>
                  <Th>Username</Th>
                  <Th>Role</Th>
                  <Th>Status</Th>
                  <Th>Password Set</Th>
                  <Th>Created</Th>
                  <Th></Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((u) => (
                <tr key={u.username} className="border-t border-line">
                  <Td>
                    <span className="font-medium">{u.username}</span>
                    {me?.via === 'session' && me.username === u.username && <span className="ml-2 text-xs text-fg-muted">(you)</span>}
                  </Td>
                  <Td>
                    <Select value={u.role} onChange={(e) => patch.mutate({ name: u.username, body: { role: e.target.value } })}>
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </Select>
                  </Td>
                  <Td>
                    <button
                      type="button"
                      className="text-sm text-accent hover:underline"
                      onClick={() => patch.mutate({ name: u.username, body: { disabled: !u.disabled } })}
                    >
                      {u.disabled ? 'Disabled — enable' : 'Active — disable'}
                    </button>
                    {u.must_change && <span className="ml-2 text-xs text-fg-muted">must change</span>}
                  </Td>
                  <Td>{fmtTime(u.password_at)}</Td>
                  <Td>{fmtTime(u.created)}</Td>
                  <Td>
                    <div className="flex justify-end gap-3">
                      <button type="button" className="text-fg-muted hover:text-fg" title="Reset password" onClick={() => setReset({ name: u.username, pw: '' })}>
                        <KeyRound className="size-4" />
                      </button>
                      <button type="button" className="text-fg-muted hover:text-danger" title="Delete" onClick={() => setDel(u.username)}>
                        <Trash2 className="size-4" />
                      </button>
                    </div>
                  </Td>
                </tr>
                ))}
              </tbody>
            </Table>
            <div className="px-4 py-3">
              <ErrorBox error={patch.error || remove.error} />
            </div>
          </Card>
        </div>
      )}

      <Confirm
        open={!!del}
        onOpenChange={(o) => !o && setDel('')}
        title={`Delete ${del}?`}
        confirmLabel="Delete"
        danger
        onConfirm={() => remove.mutate(del)}
      >
        This removes the account and ends its sessions. It cannot be undone.
      </Confirm>

      <Confirm
        open={!!reset}
        onOpenChange={(o) => !o && setReset(null)}
        title={`Reset ${reset?.name}'s password`}
        confirmLabel="Reset"
        onConfirm={() => {
          if (reset && reset.pw.length >= 12) patch.mutate({ name: reset.name, body: { password: reset.pw } })
          setReset(null)
        }}
      >
        <div className="space-y-2">
          <Fact label="Account" value={reset?.name ?? ''} />
          <Field label="New Password" hint="At least 12 characters. This signs the account's current sessions out.">
            <Input type="password" autoComplete="new-password" value={reset?.pw ?? ''} onChange={(e) => setReset((r) => (r ? { ...r, pw: e.target.value } : r))} />
          </Field>
        </div>
      </Confirm>
    </Page>
  )
}
