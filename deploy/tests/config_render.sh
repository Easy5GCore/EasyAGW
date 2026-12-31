#!/usr/bin/env bash
# The daemon's config rendered by install.sh: the identity switches, the pair role, the secret, and (when a
# built daemon is at bin/easyagw or on the PATH) its own -validate on every variant.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"

DAEMON=''
for c in "$D/../bin/easyagw" "$(command -v easyagw || true)"; do
	if [ -n "$c" ] && [ -x "$c" ]; then DAEMON=$c; break; fi
done
variant() { # variant NAME LINE...: renders, checks the file is valid for the daemon
	site "${@:2}"
	inst | file_of /etc/easyagw/config.yaml >"$T/$1.yaml"
	[ -s "$T/$1.yaml" ] || fail "$1: no config rendered"
	if [ -n "$DAEMON" ]; then "$DAEMON" -validate -c "$T/$1.yaml" >/dev/null || fail "$1: the daemon refuses the config"; else echo "note: no daemon binary, $1 not validated" >&2; fi
}
variant default
c=$T/default.yaml
grep -q '^  interface: ens20.60$' "$c" || fail "the access interface is not the VLAN sub-interface"
grep -q '^  vlan_id: 60$' "$c" || fail "radius.vlan_id is not the access VLAN"
grep -q '^  listen_addr: 203.0.113.50:1812$' "$c" || fail "RADIUS does not listen on TWAG_IP"
grep -q '^    listen_addr: 203.0.113.50:1813$' "$c" || fail "accounting does not listen on TWAG_IP"
grep -q '^  secret: "change-me-radius"$' "$c" || fail "the RADIUS secret is missing"
grep -q '^  mnc: "01"$' "$c" || fail "the MNC lost its leading zero"
grep -q '^  initial_role: active$' "$c" || fail "a single node must start active"
grep -q '^  node_loopback: 203.0.113.52$' "$c" || fail "no node loopback"
grep -q '^  policy_table: 210$' "$c" || fail "the GTP table is not 210"
grep -q '^  enable_ip_forwarding: false$' "$c" || fail "the daemon must not write sysctls (it is unprivileged)"
grep -q '^    peer_addr: 203.0.113.11:3868$' "$c" || fail "no STa peer"
if grep -q 'origin_host' "$c"; then fail "node identity: origin_host must come from ha.node_name"; fi
if grep -q 'local_gtpc_ip' "$c"; then fail "node source: local_gtpc_ip must come from ha.node_loopback"; fi
# the pair: standby at start
variant pair NODE_ID=a
grep -q '^  initial_role: standby$' "$T/pair.yaml" || fail "a pair node must start standby"
# shared identity and service source
variant shared S2A_SOURCE=service STA_IDENTITY=shared
grep -q '^    origin_host: twag.epc.mnc001.mcc001.3gppnetwork.org$' "$T/shared.yaml" || fail "shared STa identity"
grep -q '^  local_gtpc_ip: 203.0.113.50$' "$T/shared.yaml" || fail "service S2a source"
# a 3-digit MNC, no VLAN
variant mnc3 MCC=310 MNC=410 -ACCESS_VLAN
grep -q '^  realm: epc.mnc410.mcc310.3gppnetwork.org$' "$T/mnc3.yaml" || fail "a 3-digit MNC realm"
grep -q '^  vlan_id: 10$' "$T/mnc3.yaml" || fail "no VLAN: radius.vlan_id keeps the daemon default"
grep -q '^  interface: ens20$' "$T/mnc3.yaml" || fail "no VLAN: the NIC itself"
# more than one AP subnet and DNS server, and a PGW user-plane address of its own
variant lists 'AP_SUBNETS="192.0.2.0/24 198.51.100.0/24"' 'ACCESS_DNS="10.10.0.53"' PGW_GTPU_IP=198.51.100.38
grep -q '^  allowed_source_subnets: \[192.0.2.0/24, 198.51.100.0/24\]$' "$T/lists.yaml" || fail "AP subnets"
grep -q '^  remote_pgw_gtpu_ip: 198.51.100.38$' "$T/lists.yaml" || fail "PGW user-plane address"
# the unit: the daemon runs unprivileged with the three capabilities
site
u=$(inst | file_of /etc/systemd/system/easyagw.service)
grep -q '^User=easyagw$' <<<"$u" || fail "the daemon unit does not run as easyagw"
grep -q '^AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE$' <<<"$u" || fail "capabilities"
grep -q '^ExecStartPre=+/usr/sbin/modprobe gtp$' <<<"$u" || fail "no modprobe gtp"
echo ok
