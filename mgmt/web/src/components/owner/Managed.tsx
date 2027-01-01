// The "Managed by EasyManager" surfaces: the banner on owned pages and the
// read-only gate that turns a page's forms off while EasyManager owns the node
// and the page is not framed inside it. The API's 409 managed_by_easymanager is
// the real guard; this is the plain way to see the page without trying to change
// what EasyManager owns.
import { useEffect, useRef, type ReactNode } from 'react'
import { Link, useRouterState } from '@tanstack/react-router'
import { ExternalLink } from 'lucide-react'
import { useOwner } from '@/lib/auth'
import { appPath, embed } from '@/lib/env'
import { isReadOnlyPage, locked, managerUrl, showsBanner } from '@/lib/owner'
import { Button, Callout } from '@/components/ui'

/** useManagedState says whether the current page is owned for this person and why. */
export function useManagedState() {
  const { data: me } = useOwner()
  const path = appPath(useRouterState({ select: (s) => s.location.pathname }))
  const isLocked = locked(me?.owned, embed)
  return { me, path, banner: isLocked && showsBanner(path), readOnly: isLocked && isReadOnlyPage(path) }
}

/** ManagedBanner tops an owned page: the node is managed by EasyManager, with a button that opens it. */
export function ManagedBanner() {
  const { me, banner, readOnly } = useManagedState()
  if (!banner || !me?.owned) return null
  const url = managerUrl(me)
  return (
    <div className="border-b border-line px-4 py-3 sm:px-6 lg:px-8" data-keep-enabled>
      <Callout tone="accent" title={`Managed by EasyManager${me.manager_name ? `: ${me.manager_name}` : ''}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p>
            {readOnly
              ? 'This page is read-only here. Make changes in EasyManager (or release this node from Ownership).'
              : 'Its configuration is changed in EasyManager: a change made here is refused. Tools and sessions stay here.'}
          </p>
          <div className="flex items-center gap-2">
            <Link to="/owner" className="text-sm text-accent hover:underline">
              Ownership
            </Link>
            {url && (
              <a href={url} target="_blank" rel="noopener noreferrer">
                <Button size="sm" variant="primary">
                  <ExternalLink className="size-3.5" /> Open EasyManager
                </Button>
              </a>
            )}
          </div>
        </div>
      </Callout>
    </div>
  )
}

const keepEnabled = '[role=tab],[role=tablist] *,[role=radio],[role=radiogroup] *,[aria-expanded],[data-keep-enabled],[data-keep-enabled] *'

/** ReadOnlyGate turns the controls of an owned page off (inputs, selects and
 * buttons), except navigation inside the page (tabs, switches between views,
 * folds). */
export function ReadOnlyGate({ children }: { children: ReactNode }) {
  const { readOnly } = useManagedState()
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const el = ref.current
    if (!el || !readOnly) return
    const off = new Set<Element>()
    const apply = () => {
      el.querySelectorAll('input, select, textarea, button').forEach((c) => {
        if (c.matches(keepEnabled) || (c as HTMLInputElement).disabled) return
        ;(c as HTMLInputElement).disabled = true
        c.setAttribute('data-owned-off', '')
        off.add(c)
      })
    }
    apply()
    const mo = new MutationObserver(apply)
    mo.observe(el, { childList: true, subtree: true })
    return () => {
      mo.disconnect()
      off.forEach((c) => {
        ;(c as HTMLInputElement).disabled = false
        c.removeAttribute('data-owned-off')
      })
    }
  }, [readOnly])
  return (
    <div ref={ref} className="contents" data-read-only={readOnly || undefined}>
      {children}
    </div>
  )
}
