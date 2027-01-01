// Ownership by EasyManager (GET /owner, surfaced through useMe): the words and
// logic the shell's banner and the read-only pages share. Pure, so owner.test.ts
// can check them. EasyAGW's owner record is flat (manager_name, manager_url on
// the Owner itself) and there is no via-owner session concept: the node is
// reached with its own bearer token or framed inside EasyManager (embed). So a
// node is locked whenever an owner holds it and the page is not embedded.
import type { Owner } from './types'

/** The pages whose forms are all configuration the owner alone changes: while
 * EasyManager owns the node and the page is not framed inside it, their controls
 * are off (the API also answers 409 managed_by_easymanager). Gateway config,
 * site settings, the RadSec certificates and the raw config files. */
export const READ_ONLY_PAGES = ['/config', '/settings', '/certificates', '/files']

/** Pages that show the "Managed by EasyManager" banner: the read-only ones plus
 * the pages that hold operational tools (HA, services, backups, upgrade) whose
 * owned writes answer 409 but whose tools stay usable. */
export const BANNER_PAGES = [...READ_ONLY_PAGES, '/ha', '/services', '/backups', '/upgrade']

const under = (path: string, p: string) => path === p || path.startsWith(p + '/')

/** isReadOnlyPage: the page's forms are off while owned. */
export function isReadOnlyPage(path: string): boolean {
  return READ_ONLY_PAGES.some((p) => under(path, p))
}

/** showsBanner: the page shows the banner while owned. */
export function showsBanner(path: string): boolean {
  return BANNER_PAGES.some((p) => under(path, p))
}

/** locked: the person cannot change owned settings here — an owner holds the
 * node and the page is not framed inside EasyManager. */
export function locked(owned: boolean | undefined, embed: boolean): boolean {
  return !embed && !!owned
}

/** managedBy words the badge ("" when no EasyManager owns the node). */
export function managedBy(me: Pick<Owner, 'owned' | 'manager_name'> | null | undefined): string {
  return me?.owned && me.manager_name ? `Managed by EasyManager: ${me.manager_name}` : ''
}

/** managerUrl is where EasyManager's web UI is: the record's url, else its first node. */
export function managerUrl(me: Pick<Owner, 'manager_url' | 'nodes'> | null | undefined): string {
  const u = me?.manager_url || me?.nodes?.[0]?.url || ''
  return /^https?:\/\//.test(u) ? u : ''
}
