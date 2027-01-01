/*
 * EasyAGW's Make Active wiring for the shared cluster diagram. Unlike the
 * core, EasyIMS and EasyDNS (which forward a switchover to any pair), this
 * gateway can switch only its OWN pair: it has no forwarding path to the
 * others. The cluster model marks every other pair "Not Switchable Here"
 * (the core or EasyManager switches those), so onMakeActive is only ever
 * called for the agw pair, where it asks this node's own controller
 * (POST /ha/switchover {target}).
 */
import { clusterSwitchCaps, type ClusterActions, type ClusterHAStatusLike, type ClusterKind, type ClusterSwitch, type ClusterSwitchResult } from '@/lib/cluster'

/** OWN_PAIR is the pair this product runs. */
export const OWN_PAIR: ClusterKind = 'agw'

/** agwSwitchCaps is what stands against each pair's switchover on this page (status: this node's HA status, null on a single node). */
export function agwSwitchCaps(status: ClusterHAStatusLike | null, canHA: boolean): Record<ClusterKind, ClusterSwitch> {
  return clusterSwitchCaps(OWN_PAIR, status, canHA)
}

/** agwSwitchCall is Make Active's call: only the agw pair, through POST /ha/switchover (its controller checks the standby). */
export function agwSwitchCall(post: (path: string, body: { target: 'a' | 'b' }) => Promise<unknown>): ClusterActions['onMakeActive'] {
  return async (pair, node): Promise<ClusterSwitchResult> => {
    if (pair !== OWN_PAIR) return { accepted: false, reason: 'Switch this pair from the core or EasyManager.' }
    await post('/ha/switchover', { target: node })
    return { accepted: true }
  }
}
