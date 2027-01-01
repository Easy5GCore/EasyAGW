// The pairing form's logic, ported from EasyIMS (web/src/lib/hapage.ts). The joining node makes a one-time code;
// node a proves it over HTTPS pinned to the joining node's certificate fingerprint.

export function formatCode(code: string): string {
  const c = normCode(code)
  return c.replace(/(.{4})(?=.)/g, '$1-')
}

export function normCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '')
}

/** normFingerprint returns AA:BB:… (64 hex digits), or "" when the text is not a SHA-256 fingerprint. */
export function normFingerprint(fp: string): string {
  const h = fp.trim().replace(/^sha256[:\s=]*/i, '').replace(/[:\s-]/g, '').toUpperCase()
  return /^[0-9A-F]{64}$/.test(h) ? h.match(/../g)!.join(':') : ''
}

export function fingerprintsMatch(a: string, b: string): boolean {
  const x = normFingerprint(a)
  return x !== '' && x === normFingerprint(b)
}

export function countdown(expires: string, nowMs: number): string {
  const s = Math.max(0, Math.round((Date.parse(expires) - nowMs) / 1000))
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

export function isIPv4(v: string): boolean {
  return IPV4.test(v.trim())
}

export interface AddrSet { management: string; transit: string; loopback: string; link: string }
export interface PairForm { peer_address: string; fingerprint: string; code: string; upstream_rid: string; own: AddrSet; peer: AddrSet }

export const ADDR_KEYS: (keyof AddrSet)[] = ['management', 'transit', 'loopback', 'link']

export function peerAddressError(v: string): string | undefined {
  const a = v.trim()
  if (!a) return "The joining node's management address is required."
  if (/^\d+(\.\d+){3}:\d+$/.test(a)) return "The address only: the port is this product's web UI port."
  if (!isIPv4(a)) return "The joining node's management IPv4 address (not a name or a URL)."
  const [o1, o2] = a.split('.').map(Number)
  if (a === '0.0.0.0') return 'The unspecified address is not a node.'
  if (o1 === 127) return 'A loopback address is this node.'
  if (o1 === 169 && o2 === 254) return 'A link-local address is refused.'
  if (o1 >= 224 && o1 <= 239) return 'A multicast address is refused.'
  if (a === '255.255.255.255') return 'The broadcast address is refused.'
  return undefined
}

/** pairFormErrors: field errors by "peer_address", "own.transit", …; a replacement needs only the greeting fields. */
export function pairFormErrors(f: PairForm, mode: 'pair' | 'replace'): Record<string, string> {
  const e: Record<string, string> = {}
  const pa = peerAddressError(f.peer_address)
  if (pa) e.peer_address = pa
  if (!normFingerprint(f.fingerprint)) e.fingerprint = 'A SHA-256 fingerprint: 64 hex digits.'
  if (normCode(f.code).length !== 20) e.code = 'The join code is 20 letters and digits.'
  if (mode === 'replace') return e
  if (!isIPv4(f.upstream_rid)) e.upstream_rid = 'An IPv4 router ID.'
  const seen = new Map<string, string>()
  for (const side of ['own', 'peer'] as const) {
    for (const k of ADDR_KEYS) {
      const path = `${side}.${k}`
      const v = f[side][k].trim()
      if (!isIPv4(v)) {
        e[path] = 'An IPv4 address.'
        continue
      }
      if (seen.has(v)) e[path] = `Also used for ${seen.get(v)}.`
      else seen.set(v, path)
    }
  }
  if (isIPv4(f.upstream_rid) && seen.has(f.upstream_rid.trim())) e.upstream_rid = "The upstream router is not one of the pair's addresses."
  return e
}

export const STAGE_TEXT: Record<string, string> = {
  adopt: "making this node the pair's active node (adopt)",
  replace: 'pointing the pair link at the replacement (replace)',
  bundle: 'making the bundle',
  send: 'sending the bundle',
  join: 'the joining node joins as the standby',
}
