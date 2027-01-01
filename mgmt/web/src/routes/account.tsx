import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { UserCog } from 'lucide-react'
import { api } from '@/lib/api'
import { useMe } from '@/lib/auth'
import { Button, Callout, Card, CardHeader, ErrorBox, Field, Input, PageHeader } from '@/components/ui'
import { Page } from '@/components/layout/AppShell'

// AccountPage: the signed-in person's own account — change the password. The
// owner token has no password (it is the machine path), so it only says so.
export function AccountPage() {
  const { data: me } = useMe()
  const [cur, setCur] = useState('')
  const [nw, setNw] = useState('')
  const [confirm, setConfirm] = useState('')
  const [done, setDone] = useState(false)
  const m = useMutation({
    mutationFn: () => api.post('/auth/password', { current: cur, new: nw }),
    onSuccess: () => {
      setDone(true)
      setCur('')
      setNw('')
      setConfirm('')
    },
  })
  const mismatch = nw !== '' && confirm !== '' && nw !== confirm

  return (
    <Page>
      <PageHeader icon={<UserCog className="size-4.5" />} title="My Account" description="Your sign-in and password." />
      {me?.via === 'owner' ? (
        <Callout tone="info" title="Signed in with the owner token">
          The owner token is the machine path (EasyManager and automation) and has no password. Sign in with a username to manage a password.
        </Callout>
      ) : (
        <div className="max-w-md space-y-4">
          {me?.must_change && (
            <Callout tone="warn" title="Choose a new password">
              This account still uses its initial password. Set a new one to finish signing in.
            </Callout>
          )}
          <Card>
            <CardHeader title={`Signed in as ${me?.username ?? ''}${me?.role ? ` — ${me.role}` : ''}`} />
            <form
              className="space-y-3 p-4"
              onSubmit={(e) => {
                e.preventDefault()
                if (!mismatch && cur && nw.length >= 12) m.mutate()
              }}
            >
              <Field label="Current Password">
                <Input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} />
              </Field>
              <Field label="New Password" hint="At least 12 characters.">
                <Input type="password" autoComplete="new-password" value={nw} onChange={(e) => setNw(e.target.value)} />
              </Field>
              <Field label="Confirm New Password">
                <Input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
              </Field>
              {mismatch && <Callout tone="warn">The new passwords do not match.</Callout>}
              <ErrorBox error={m.error} />
              {done && <Callout tone="ok">Your password was changed.</Callout>}
              <Button type="submit" variant="primary" loading={m.isPending} disabled={!cur || nw.length < 12 || mismatch}>
                Change Password
              </Button>
            </form>
          </Card>
        </div>
      )}
    </Page>
  )
}
