#!/usr/bin/env bash
# The three access modes: an auth_only site with no access NIC, a tunnel site (SoftGRE/EoGRE bridge) and a vlan site. What
# install.sh renders into the daemon's config, what network.sh renders (and does not), RadSec, the firewall rules, and the
# refusals. When a built daemon is at bin/easyagw, its own -validate runs on every config.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"

DAEMON=''
for c in "$D/../bin/easyagw" "$(command -v easyagw || true)"; do
	if [ -n "$c" ] && [ -x "$c" ]; then DAEMON=$c; break; fi
done
cfg() { # cfg NAME: renders the current site, validates it with the daemon, leaves it in $T/NAME.yaml
	inst | file_of /etc/easyagw/config.yaml >"$T/$1.yaml"
	[ -s "$T/$1.yaml" ] || fail "$1: no config rendered"
	if [ -n "$DAEMON" ]; then "$DAEMON" -validate -c "$T/$1.yaml" >/dev/null || fail "$1: the daemon refuses the config"; else echo "note: no daemon binary, $1 not validated" >&2; fi
}
has() { grep -q -- "$1" "$2" || fail "$3"; }
hasnt() { if grep -q -- "$1" "$2"; then fail "$3"; fi; }
files_of() { grep '^### ' <<<"$1" | sed 's/^### //'; }

# ---- auth_only, no access NIC (the example as shipped)
bare_site
cfg authonly
c=$T/authonly.yaml
has '^  default_mode: auth_only$' "$c" "auth_only: default_mode"
has '^  interface: lo$' "$c" "auth_only: no access NIC renders the loopback placeholder"
has '^    enabled: false$' "$c" "auth_only: DHCP is not off"
has '^  arp_proxy: {enabled: false}$' "$c" "auth_only: the ARP proxy is not off"
has '^  forwarding: {enabled: false}$' "$c" "auth_only: forwarding is not off"
hasnt '^tunnel:' "$c" "auth_only: a tunnel block"
hasnt 'interface_mtu' "$c" "auth_only: a DHCP MTU nobody asked for"
has '^    enabled: false$' "$c" "RadSec is off by default"
nw=$(net)
f=$(files_of "$nw")
if grep -q 'ens20\|br-agw\|15-' <<<"$f"; then fail "auth_only: network.sh renders an access interface: $f"; fi
grep -q '^### /etc/systemd/network/20-ens19.network' <<<"$nw" || fail "auth_only: no transit network"
sc=$(file_of /etc/sysctl.d/90-easyagw.conf <<<"$nw")
if grep -q 'ip_forward' <<<"$sc"; then fail "auth_only: forwarding is on for a gateway with no user traffic"; fi
# the firewall: RADIUS from the AP networks only, nothing about GRE or RadSec
fw=$(file_of /etc/nftables.d/easyagw.nft <<<"$nw")
grep -q 'udp dport { 1812, 1813 } ip saddr @ap_nets accept' <<<"$fw" || fail "firewall: RADIUS is not opened to the AP networks"
grep -q 'udp dport { 1812, 1813 } drop' <<<"$fw" || fail "firewall: RADIUS is not closed to the rest"
grep -q 'elements = { 192.0.2.0/24 }' <<<"$fw" || fail "firewall: the AP networks"
grep -q 'udp dport 3799 accept' <<<"$fw" || fail "firewall: CoA/DM out"
if grep -q 'gre\|2083' <<<"$fw"; then fail "firewall: GRE or RadSec rules on an auth_only site without them"; fi
grep -q 'policy accept' <<<"$fw" || fail "firewall: a policy other than accept would close the host"
file_of /etc/systemd/system/easyagw-fw.service <<<"$nw" | grep -q '^ExecStart=/usr/sbin/nft -f /etc/nftables.d/easyagw.nft$' || fail "firewall: no unit"
# the modules: only the GTP one
file_of /etc/modules-load.d/easyagw.conf < <(inst) | grep -q 'ip_gre' && fail "auth_only: ip_gre is loaded"
# FIREWALL=no: no table, no unit
bare_site FIREWALL=no
nw=$(net)
if grep -q 'easyagw.nft\|easyagw-fw' <<<"$nw"; then fail "FIREWALL=no still renders the firewall"; fi

# ---- auth_only with RadSec, the new tuning keys, and an access NIC given anyway (a live SSID uses vlan)
bare_site RADSEC_ENABLED=yes RADSEC_REQUIRE_CLIENT_CERT=yes DHCP_INTERFACE_MTU=1400 AUTH_ONLY_SESSION_TIMEOUT=3900 RADSEC_LISTEN=0.0.0.0:2084
cfg radsec
c=$T/radsec.yaml
has '^    enabled: true$' "$c" "RadSec enabled"
has '^    listen_addr: 0.0.0.0:2084$' "$c" "RadSec listen"
has '^    cert_file: /etc/easyagw/radsec/server.pem$' "$c" "RadSec cert path"
has '^    key_file: /etc/easyagw/radsec/server.key$' "$c" "RadSec key path"
has '^    client_ca_file: /etc/easyagw/radsec/ap-ca.pem$' "$c" "RadSec client CA path"
has '^    require_client_cert: true$' "$c" "RadSec client certificates are required by default"
has '^auth_only:$' "$c" "auth_only block"
has '^  session_timeout_seconds: 3900$' "$c" "auth_only session timeout"
fw=$(file_of /etc/nftables.d/easyagw.nft < <(net))
grep -q 'tcp dport 2084 ip saddr @ap_nets accept' <<<"$fw" || fail "firewall: RadSec is not opened to the AP networks on its port"
grep -q 'tcp dport 2084 drop' <<<"$fw" || fail "firewall: RadSec is not closed to the rest"
bare_site RADSEC_ENABLED=yes RADSEC_REQUIRE_CLIENT_CERT=no
cfg radsec_lab
has '^    require_client_cert: false$' "$T/radsec_lab.yaml" "RadSec lab mode"
# a NIC given on an auth_only site: the access side is on (DHCP, ARP), the mode stays auth_only
bare_site ACCESS_IF=ens20 ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"'
cfg authonly_nic
has '^  default_mode: auth_only$' "$T/authonly_nic.yaml" "auth_only with a NIC: default_mode"
has '^  interface: ens20$' "$T/authonly_nic.yaml" "auth_only with a NIC: the NIC"
has '^  arp_proxy: {enabled: true}$' "$T/authonly_nic.yaml" "auth_only with a NIC: the access side is off"
net | grep -q '^### /etc/systemd/network/15-ens20.network' || fail "auth_only with a NIC: no access network"

# ---- tunnel
bare_site ACCESS_MODE=tunnel ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"' 'TUNNEL_ALLOWED_SOURCES="192.0.2.0/24 198.51.100.0/24"' \
	DHCP_INTERFACE_MTU=1400 TUNNEL_INNER_VLAN=100 TUNNEL_GRE_KEY=7
cfg tunnel
c=$T/tunnel.yaml
has '^  default_mode: tunnel$' "$c" "tunnel: default_mode"
has '^  interface: br-agw$' "$c" "tunnel: the access interface is the default bridge"
has '^    interface_mtu: 1400$' "$c" "tunnel: DHCP MTU"
has '^tunnel:$' "$c" "tunnel: no block"
has '^  enabled: true$' "$c" "tunnel: not enabled"
has '^  local_ip: 203.0.113.50$' "$c" "tunnel: the endpoint is TWAG_IP by default"
has '^  allowed_source_subnets: \[192.0.2.0/24, 198.51.100.0/24\]$' "$c" "tunnel: allowed sources"
has '^  inner_vlan_id: 100$' "$c" "tunnel: inner VLAN"
has '^  gre_key: 7$' "$c" "tunnel: GRE key"
has '^  mtu: 1462$' "$c" "tunnel: MTU default"
has '^  manage_bridge: true$' "$c" "tunnel: the daemon owns the bridge by default"
has '^  port_isolation: true$' "$c" "tunnel: port isolation default"
has '^  reflect_keepalive: true$' "$c" "tunnel: keepalive reflection default"
has '^  idle_timeout_seconds: 300$' "$c" "tunnel: idle timeout default"
mods=$(file_of /etc/modules-load.d/easyagw.conf < <(inst))
grep -q '^ip_gre$' <<<"$mods" && grep -q '^bridge$' <<<"$mods" || fail "tunnel: ip_gre and bridge are not loaded at boot"
u=$(file_of /etc/systemd/system/easyagw.service < <(inst))
grep -q '^ExecStartPre=+/usr/sbin/modprobe ip_gre$' <<<"$u" || fail "tunnel: the unit does not load ip_gre"
grep -q '^ExecStartPre=+/usr/sbin/modprobe bridge$' <<<"$u" || fail "tunnel: the unit does not load bridge"
nw=$(net)
f=$(files_of "$nw")
# one owner of the bridge: the daemon. network.sh makes no access interface
if grep -q 'br-agw\|/15-' <<<"$f"; then fail "tunnel: network.sh makes an access interface while the daemon owns the bridge: $f"; fi
grep -q '^### /etc/sysctl.d/90-easyagw.conf' <<<"$nw" && file_of /etc/sysctl.d/90-easyagw.conf <<<"$nw" | grep -q '^net.ipv4.ip_forward = 1$' || fail "tunnel: forwarding is off"
fw=$(file_of /etc/nftables.d/easyagw.nft <<<"$nw")
grep -q 'set tunnel_srcs .* elements = { 192.0.2.0/24, 198.51.100.0/24 }' <<<"$fw" || fail "firewall: the tunnel sources"
grep -q 'ip daddr 203.0.113.50 ip protocol gre ip saddr @tunnel_srcs accept' <<<"$fw" || fail "firewall: GRE is not opened to the allowed sources"
grep -q 'ip daddr 203.0.113.50 icmp type echo-request ip saddr @tunnel_srcs accept' <<<"$fw" || fail "firewall: the keepalive ping is not opened"
grep -q 'ip daddr 203.0.113.50 ip protocol { gre, icmp } drop' <<<"$fw" || fail "firewall: GRE and ICMP are not closed to the rest"
# TWAG_IP is the tunnel endpoint: no second address on twag0
if [ "$(file_of /etc/systemd/network/10-twag0.network <<<"$nw" | grep -c '^Address=')" != 1 ]; then fail "tunnel: a second address on twag0 for the default endpoint"; fi
# a bridge made by networkd instead (TUNNEL_MANAGE_BRIDGE=no): the daemon only uses it
bare_site ACCESS_MODE=tunnel ACCESS_IF=br-agw ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"' TUNNEL_ALLOWED_SOURCES=192.0.2.0/24 TUNNEL_MANAGE_BRIDGE=no
cfg tunnel_nobr
has '^  manage_bridge: false$' "$T/tunnel_nobr.yaml" "tunnel: manage_bridge false"
nw=$(net)
file_of /etc/systemd/network/10-br-agw.netdev <<<"$nw" | grep -q '^Kind=bridge$' || fail "tunnel no manage_bridge: networkd does not make the bridge"
file_of /etc/systemd/network/15-br-agw.network <<<"$nw" | grep -q '^IPv4ReversePathFilter=no$' || fail "tunnel no manage_bridge: no bridge network"
if file_of /etc/systemd/network/15-br-agw.network <<<"$nw" | grep -q '^Address='; then fail "tunnel: the bridge has an address"; fi
# a tunnel address of its own on a single node: a second /32 on twag0, a policy rule for it, the firewall on it
bare_site ACCESS_MODE=tunnel ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"' TUNNEL_ALLOWED_SOURCES=192.0.2.0/24 TUNNEL_LOCAL_IP=203.0.113.51
cfg tunnel_ip
has '^  local_ip: 203.0.113.51$' "$T/tunnel_ip.yaml" "tunnel: local_ip"
nw=$(net)
file_of /etc/systemd/network/10-twag0.network <<<"$nw" | grep -q '^Address=203.0.113.51/32$' || fail "tunnel: the endpoint /32 is not on the dummy OSPF announces"
file_of /etc/systemd/network/20-ens19.network <<<"$nw" | grep -q '^From=203.0.113.51/32$' || fail "tunnel: no policy rule for the endpoint"
file_of /etc/nftables.d/easyagw.nft <<<"$nw" | grep -q 'ip daddr 203.0.113.51 ip protocol gre' || fail "firewall: the rules are not on the endpoint"
# the terminator for an SSID of the live config, the default mode staying auth_only
bare_site TUNNEL_ENABLED=yes ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"' TUNNEL_ALLOWED_SOURCES=192.0.2.0/24
cfg tunnel_ssid
has '^  default_mode: auth_only$' "$T/tunnel_ssid.yaml" "tunnel for an SSID: default_mode"
has '^tunnel:$' "$T/tunnel_ssid.yaml" "tunnel for an SSID: no block"
# a pair node: the tunnel endpoint is the floating TWAG_IP, held by the HA controller
bare_site NODE_ID=a ACCESS_MODE=tunnel ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"' TUNNEL_ALLOWED_SOURCES=192.0.2.0/24
cfg tunnel_pair
nw=$(net)
if file_of /etc/systemd/network/10-twag0.network <<<"$nw" | grep -q '^Address='; then fail "tunnel pair node: twag0 holds an address"; fi

# ---- vlan (the original mode)
site
cfg vlan
has '^  default_mode: vlan$' "$T/vlan.yaml" "vlan: default_mode"
has '^  interface: ens20.60$' "$T/vlan.yaml" "vlan: the sub-interface"
hasnt '^tunnel:' "$T/vlan.yaml" "vlan: a tunnel block"
net | grep -q '^### /etc/systemd/network/10-ens20.60.netdev' || fail "vlan: no VLAN netdev"

# ---- refusals
refuse_bare() { # refuse_bare CMD WHAT LINE...
	local cmd=$1 what=$2 out
	shift 2
	bare_site "$@"
	out=$("$cmd")
	if grep -q '^###' <<<"$out"; then fail "$what was accepted"; fi
}
TUN=(ACCESS_MODE=tunnel ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"' TUNNEL_ALLOWED_SOURCES=192.0.2.0/24)
refuse_bare inst "a bad ACCESS_MODE" ACCESS_MODE=wifi
refuse_bare inst "vlan without a NIC" ACCESS_MODE=vlan ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"'
refuse_bare inst "an access NIC without a gateway" ACCESS_IF=ens20
refuse_bare inst "a VLAN without a NIC" ACCESS_VLAN=60
refuse_bare inst "tunnel without allowed sources" ACCESS_MODE=tunnel ACCESS_GATEWAY_IP=10.10.60.1 ACCESS_NETMASK=255.255.255.0 'ACCESS_DNS="10.10.0.53"'
refuse_bare inst "tunnel with a VLAN" "${TUN[@]}" ACCESS_IF=ens20 ACCESS_VLAN=60
refuse_bare inst "tunnel with the terminator off" "${TUN[@]}" TUNNEL_ENABLED=no
refuse_bare inst "a tunnel source that is no CIDR" "${TUN[@]}" TUNNEL_ALLOWED_SOURCES=192.0.2.1
refuse_bare inst "a tunnel MTU of 100" "${TUN[@]}" TUNNEL_MTU=100
refuse_bare inst "an inner VLAN of 4095" "${TUN[@]}" TUNNEL_INNER_VLAN=4095
refuse_bare inst "a GRE key over 32 bits" "${TUN[@]}" TUNNEL_GRE_KEY=4294967296
refuse_bare inst "a tunnel address that is the node loopback" "${TUN[@]}" TUNNEL_LOCAL_IP=203.0.113.52
refuse_bare inst "a pair node with its own tunnel address" "${TUN[@]}" NODE_ID=a TUNNEL_LOCAL_IP=203.0.113.51
refuse_bare inst "TUNNEL_MANAGE_BRIDGE=maybe" "${TUN[@]}" TUNNEL_MANAGE_BRIDGE=maybe
refuse_bare inst "a DHCP MTU of 100" DHCP_INTERFACE_MTU=100
refuse_bare inst "RADSEC_ENABLED=maybe" RADSEC_ENABLED=maybe
refuse_bare inst "a RadSec listen address without a port" RADSEC_LISTEN=0.0.0.0
refuse_bare inst "a RadSec certificate outside /etc/easyagw/radsec" RADSEC_CERT=/etc/passwd
refuse_bare inst "a RadSec path with .." RADSEC_KEY=/etc/easyagw/radsec/../shadow
refuse_bare inst "FIREWALL=on" FIREWALL=on
refuse_bare net "FIREWALL=on" FIREWALL=on
refuse_bare inst "an auth_only timeout that is no number" AUTH_ONLY_SESSION_TIMEOUT=soon
echo ok
