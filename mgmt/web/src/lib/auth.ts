import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, getToken, setToken } from './api'
import { withBase } from './env'
import type { Owner } from './types'

export const meKey = ['me'] as const

/** fetchMe reads the owner record with the token: null when there is no token or the node refuses it. */
export async function fetchMe(): Promise<Owner | null> {
  if (!getToken()) return null
  try {
    const o = await api.get<Owner>('/owner')
    return o.owned ? o : null
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return null
    throw e
  }
}

export function useMe() {
  return useQuery({ queryKey: meKey, queryFn: fetchMe, staleTime: 30_000, retry: false })
}

export function useLogout() {
  const qc = useQueryClient()
  return () => {
    setToken('')
    qc.clear()
    window.location.assign(withBase('/login'))
  }
}
