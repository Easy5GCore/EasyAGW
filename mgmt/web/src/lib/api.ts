// The node's management API (docs/MGMT-API.md). There is no OpenAPI document, so the types here are written by
// hand from the Go handlers. Auth is the owner token, sent as a bearer token.
import { appPath, withBase } from './env'

const KEY = 'easyagw.token'

function store(): Storage[] {
  try {
    return [window.sessionStorage, window.localStorage]
  } catch {
    return []
  }
}

export function getToken(): string {
  for (const s of store()) {
    const v = s.getItem(KEY)
    if (v) return v
  }
  return ''
}

/** setToken keeps the token for this tab, or (remember) in this browser. An empty token signs out. */
export function setToken(token: string, remember = false) {
  const [session, local] = store()
  session?.removeItem(KEY)
  local?.removeItem(KEY)
  if (token) (remember ? local : session)?.setItem(KEY, token)
}

export class ApiError extends Error {
  status: number
  code: string
  managerURL?: string
  constructor(status: number, code: string, detail: string, managerURL?: string) {
    super(detail)
    this.status = status
    this.code = code
    this.managerURL = managerURL
  }
}

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** request is fetch with the token; a non-2xx answer is thrown as an ApiError carrying the problem detail. */
export async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers)
  const token = getToken()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  const res = await fetch(withBase('/api/v1' + path), { ...init, headers, credentials: 'same-origin' })
  if (res.ok) return res
  let code = '', detail = res.statusText || `HTTP ${res.status}`, manager: string | undefined
  try {
    const p = (await res.json()) as { code?: string; detail?: string; title?: string; manager_url?: string }
    code = p.code ?? ''
    detail = p.detail || p.title || detail
    manager = p.manager_url
  } catch {
    /* not a problem document */
  }
  if (res.status === 401 && !appPath(location.pathname).startsWith('/login')) {
    window.dispatchEvent(new CustomEvent('easyagw:unauthorized'))
  }
  throw new ApiError(res.status, code, detail, manager)
}

async function json<T>(method: string, path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method }
  if (body instanceof FormData) init.body = body
  else if (body !== undefined) {
    init.body = JSON.stringify(body)
    init.headers = { 'Content-Type': 'application/json' }
  }
  const res = await request(path, init)
  const text = await res.text()
  return (text ? JSON.parse(text) : {}) as T
}

export const api = {
  get: <T>(path: string) => json<T>('GET', path),
  post: <T>(path: string, body?: unknown) => json<T>('POST', path, body),
  put: <T>(path: string, body?: unknown) => json<T>('PUT', path, body),
  patch: <T>(path: string, body?: unknown) => json<T>('PATCH', path, body),
  del: <T>(path: string) => json<T>('DELETE', path),
  text: async (path: string) => (await request(path)).text(),
}

/** download saves a response body as a file. */
export async function download(res: Response, fallback: string) {
  const name = /filename="?([^";]+)"?/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? fallback
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
