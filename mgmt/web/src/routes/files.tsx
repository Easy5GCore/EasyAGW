import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { api, errorMessage } from '@/lib/api'
import type { FileContent, FileInfo } from '@/lib/types'
import { Badge, Button, Callout, Confirm, ErrorBox, PageActionBar, Segmented } from '@/components/ui'
import { Loading, title } from '@/components/common'
import { SideNav, SideNavLabel } from '@/components/layout/SidePanel'
import { CodeDiff, CodeEditor } from '@/components/monaco/editors'
import { cn } from '@/lib/utils'

const urlPath = (p: string) => p.replace(/^\//, '').split('/').map(encodeURIComponent).join('/')

export function FilesPage() {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: ['files'], queryFn: () => api.get<{ files: FileInfo[] }>('/files'), refetchInterval: 5_000 })
  const [sel, setSel] = useState('')
  const path = sel || list.data?.files[0]?.path || ''
  const file = useQuery({ queryKey: ['file', path], queryFn: () => api.get<FileContent>(`/files/${urlPath(path)}`), enabled: !!path, refetchOnWindowFocus: false })
  const [draft, setDraft] = useState<{ path: string; text: string; hash: string } | null>(null)
  const [view, setView] = useState<'file' | 'base' | 'new'>('file')
  const [adopt, setAdopt] = useState(false)
  const done = () => {
    setDraft(null)
    void qc.invalidateQueries({ queryKey: ['files'] })
    void qc.invalidateQueries({ queryKey: ['file', path] })
  }
  const save = useMutation({
    mutationFn: () => api.put<{ note: string }>(`/files/${urlPath(path)}`, { content: draft!.text, hash: draft!.hash }),
    onSuccess: (r) => {
      toast.success(r.note)
      done()
    },
  })
  const kept = useMutation({
    mutationFn: (action: 'adopt' | 'discard') => api.post(`/settings/kept/${urlPath(path)}`, { action, hash: file.data!.new_sha256 }),
    onSuccess: () => {
      setAdopt(false)
      setView('file')
      done()
    },
    onError: (e) => toast.error(errorMessage(e)),
  })
  const f = file.data
  const dirty = draft?.path === path
  const shown = view === 'base' && f?.base !== undefined ? 'base' : view === 'new' && f?.new !== undefined ? 'new' : 'file'
  return (
    <div className="flex h-full min-h-0">
      <SideNav id="files" title="Files" count={list.data?.files.length} className="border-r border-line bg-surface">
        <div className="space-y-0.5 p-1.5">
          {list.data?.files.map((x) => (
            <button key={x.path} type="button" onClick={() => { setSel(x.path); setDraft(null); save.reset() }} aria-current={x.path === path ? 'page' : undefined} className={cn('flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[13px]', x.path === path ? 'bg-accent-soft font-medium text-accent' : 'text-fg-muted hover:bg-surface-3 hover:text-fg')}>
              <SideNavLabel name={x.path} />
              {(x.new_pending || x.state !== 'in_sync') && x.state !== 'untracked' && <span className="size-1.5 shrink-0 rounded-full bg-warn" />}
            </button>
          ))}
        </div>
      </SideNav>
      <div className="flex min-w-0 flex-1 flex-col">
        <ErrorBox error={list.error ?? file.error ?? save.error} className="m-3" />
        {!f ? (file.isLoading || list.isLoading ? <Loading /> : null) : (
          <>
            <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2 text-[13px]">
              <span className="mono font-medium break-all">{f.path}</span>
              <Badge tone={f.state === 'in_sync' ? 'ok' : f.state === 'untracked' ? 'neutral' : 'warn'}>State: {title(f.state)}</Badge>
              <Badge tone={f.writable ? 'info' : 'neutral'}>Writable: {f.writable ? 'Yes' : 'No'}</Badge>
              {f.applies && <span className="text-fg-muted">Applies To: {f.applies}</span>}
              <div className="ml-auto">
                <Segmented value={shown} onChange={setView} options={[{ value: 'file', label: 'File' }, { value: 'base', label: 'Kit Diff', disabled: f.base === undefined }, { value: 'new', label: 'Kept New', disabled: f.new === undefined }]} />
              </div>
            </div>
            {shown === 'new' && (
              <div className="p-3">
                <Callout tone="warn">
                  A newer rendering was kept next to your edit.
                  <div className="mt-2 flex gap-2">
                    <Button size="sm" disabled={!f.writable} onClick={() => setAdopt(true)}>Adopt The New Version</Button>
                    <Button size="sm" variant="outline" loading={kept.isPending} onClick={() => kept.mutate('discard')}>Keep My Edit</Button>
                  </div>
                </Callout>
              </div>
            )}
            <div className="min-h-0 flex-1">
              {shown === 'file' ? (
                <CodeEditor path={f.path} language={f.language} readOnly={!f.writable} value={dirty ? draft.text : f.content} onChange={(text) => setDraft(text === f.content ? null : { path, text, hash: dirty ? draft.hash : f.sha256 })} />
              ) : (
                <CodeDiff language={f.language} original={shown === 'base' ? f.base! : f.content} modified={shown === 'base' ? f.content : f.new!} />
              )}
            </div>
            {f.writable && (
              <PageActionBar className="mt-0">
                <Badge tone={dirty ? 'warn' : 'neutral'}>Unsaved Changes: {dirty ? 'Yes' : 'No'}</Badge>
                <Button variant="outline" disabled={!dirty} onClick={() => { setDraft(null); save.reset() }}>Discard</Button>
                <Button variant="primary" disabled={!dirty} loading={save.isPending} onClick={() => save.mutate()}>Save</Button>
              </PageActionBar>
            )}
          </>
        )}
      </div>
      <Confirm open={adopt} onOpenChange={setAdopt} danger title="Adopt The New Version?" confirmLabel="Adopt" loading={kept.isPending} onConfirm={() => kept.mutate('adopt')}>
        Your hand edit of {path} is lost.
      </Confirm>
    </div>
  )
}
