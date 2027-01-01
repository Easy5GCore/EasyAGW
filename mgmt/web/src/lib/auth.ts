import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, getToken, setToken } from './api'
import { withBase } from './env'
import type { Me, Owner } from './types'

export const meKey = ['me'] as const
export const ownerKey = ['owner'] as const

/** fetchMe reads who the caller is (GET /auth/me): a signed-in account or the
 * owner token. null when there is no token or the node refuses it. It works
 * whether or not EasyManager owns the node. */
export async function fetchMe(): Promise<Me | null> {
  if (!getToken()) return null
  try {
    return await api.get<Me>('/auth/me')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return null
    throw e
  }
}

export function useMe() {
  return useQuery({ queryKey: meKey, queryFn: fetchMe, staleTime: 30_000, retry: false })
}

/** fetchOwner reads the owner record (GET /owner) for the managed-by banner;
 * its public part answers without a token. */
export async function fetchOwner(): Promise<Owner | null> {
  try {
    return await api.get<Owner>('/owner')
  } catch {
    return null
  }
}

export function useOwner() {
  return useQuery({ queryKey: ownerKey, queryFn: fetchOwner, staleTime: 30_000, retry: false })
}

export function useLogout() {
  const qc = useQueryClient()
  return () => {
    void api.post('/auth/logout').catch(() => {})
    setToken('')
    qc.clear()
    window.location.assign(withBase('/login'))
  }
}
