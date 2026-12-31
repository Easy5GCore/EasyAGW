#!/usr/bin/env bash
# The EasyAGW host's L3 network, rendered from the site file: the transit NIC, the service /32s on dummy
# interfaces, the access NIC (and VLAN sub-interface), policy routing, sysctls, and FRR with OSPF.
# Idempotent: a file is rewritten only when it differs. Modelled on Easy5GCore/EasyCore-ePDG deploy/network.sh.
#
#   sudo deploy/network.sh [--site FILE] [--ha] [--dry-run] [--print] [--out DIR]
#
#   --site FILE  the host's settings (default /etc/easyagw-kit/site.env; start from deploy/site.env.example)
#   --ha         a node of a gateway HA pair (also implied by NODE_ID in the site file): twag0 holds no
#                address (the HA controller adds TWAG_IP on the active node), NODE_LOOPBACK is required
#   --adopt      take over files this kit never wrote (a host set up by hand): each is replaced and kept as
#                <file>.pre-kit. Files the kit wrote and you edited since are still kept
#   --release-owner  as root: take this host back from EasyManager
#   --dry-run    show how the rendered files differ from the installed ones; change nothing
#   --print      print the rendered files (implies --dry-run, no root needed)
#   --out DIR    write the rendered files under DIR at their target paths (implies --dry-run)
#
# What it writes (the management NIC stays with your own netplan):
#   /etc/systemd/networkd.conf.d/10-keep-foreign.conf   networkd never flushes FRR's or the daemon's routes and rules
#   /etc/systemd/network/10-twag0.{netdev,network}      dummy twag0 with TWAG_IP (none with --ha)
#   /etc/systemd/network/10-dummy-node.{netdev,network} NODE_LOOPBACK, the node's own /32 (when set)
#   /etc/systemd/network/10-<ACCESS_IF>.<VLAN>.netdev   the VLAN sub-interface (when ACCESS_VLAN is set)
#   /etc/systemd/network/10-<ACCESS_IF>.netdev          the tunnel bridge, only when the tunnel terminator is on and
#                                                       TUNNEL_MANAGE_BRIDGE=no (otherwise the daemon makes the bridge: one owner)
#   (an auth_only site without ACCESS_IF has no access files at all)
#   /etc/systemd/network/15-<ACCESS_IF>.network         the access NIC: no address, reverse-path filter off, the VLAN
#   /etc/systemd/network/15-<ACCESS_IF>.<VLAN>.network  the VLAN sub-interface: no address, reverse-path filter off
#   /etc/systemd/network/20-<TRANSIT_IF>.network        the transit address; TRANSIT_TABLE = default via TRANSIT_GW;
#                                                       rules: traffic sourced from TWAG_IP and NODE_LOOPBACK goes to the
#                                                       main table for OSPF_IMPORT_NETS and the transit network, and to
#                                                       TRANSIT_TABLE for everything else. UE traffic is never touched:
#                                                       the daemon's own rules (GTP_TABLE) send it into gtp0
#   /etc/sysctl.d/90-easyagw.conf                       ip_forward on; rp_filter off on all (the kernel takes the
#                                                       larger of all and the interface) and, by networkd, on the access side only
#   /etc/frr/daemons (ospfd=yes), /etc/frr/frr.conf     OSPF on the transit NIC; twag0 and dummy-node passive
#   /etc/nftables.d/easyagw.nft, easyagw-fw.service   FIREWALL=yes: nftables table easyagw_fw: RADIUS 1812/1813 and RadSec 2083
#                                                       from AP_SUBNETS only, GRE and ping to the tunnel address from
#                                                       TUNNEL_ALLOWED_SOURCES only, CoA/DM 3799 out. Policy accept: it never closes
#                                                       a port the host needs (SSH, management, OSPF)
#
# FRR is restarted, never reloaded, and only when frr.conf or the transit configuration changed. A file you edited
# by hand is kept and the new version is written next to it as <file>.new.
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/easyagw-kit/site.env
HA=0 DRY=0 PRINT=0 OUT='' ADOPT=0
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--ha) HA=1; shift ;;
	--adopt) ADOPT=1; shift ;;
	--dry-run) DRY=1; shift ;;
	--release-owner) RELEASE_OWNER=1; shift ;;
	--print) DRY=1 PRINT=1; shift ;;
	--out) OUT=${2:?--out needs a directory}; DRY=1; shift 2 ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
# shellcheck source=lib.sh
. "$D/lib.sh"
[ "$DRY" = 1 ] || owner_guard
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
[ -f "$SITE" ] || die "no site file $SITE (copy deploy/site.env.example there and fill it in)"
read_site "$SITE"
check_site
[ -z "$NODE_ID" ] || HA=1

# --- checks
need_set TRANSIT_IF TRANSIT_IP TRANSIT_GW OSPF_IMPORT_NETS
need_ipv4 TRANSIT_IP TRANSIT_GW
[[ $TRANSIT_IF =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "TRANSIT_IF is not an interface name: '$TRANSIT_IF'"
[ "$ACCESS_SIDE" = no ] || [ "$TUNNEL_ON" = yes ] || [ "$TRANSIT_IF" != "$ACCESS_IF" ] || die "TRANSIT_IF and ACCESS_IF must be two NICs"
[[ $TRANSIT_PREFIX =~ ^[0-9]{1,2}$ ]] && [ "$TRANSIT_PREFIX" -ge 8 ] && [ "$TRANSIT_PREFIX" -le 30 ] || die "TRANSIT_PREFIX must be 8 to 30: '$TRANSIT_PREFIX'"
[ -z "$TRANSIT_MTU" ] || { [[ $TRANSIT_MTU =~ ^[0-9]{3,5}$ ]] && [ "$TRANSIT_MTU" -ge 576 ] && [ "$TRANSIT_MTU" -le 9216 ]; } || die "TRANSIT_MTU must be 576 to 9216: '$TRANSIT_MTU'"
[[ $OSPF_AREA =~ ^[0-9]+(\.[0-9]+){0,3}$ ]] || die "OSPF_AREA must be a number or a dotted area id: '$OSPF_AREA'"
for k in OSPF_IMPORT_NETS OSPF_DENY_NETS; do
	for n in ${!k}; do cidr4 "$n" || die "$k in $SITE: '$n' is not a network in CIDR form"; done
done
[ -z "$OSPF_AUTH_KEY" ] || [[ $OSPF_AUTH_KEY =~ ^[A-Za-z0-9._+/=@%^~:,-]{1,16}$ ]] || die "OSPF_AUTH_KEY must be 1 to 16 characters (letters, digits and . _ + / = @ % ^ ~ : , -)"
for k in OSPF_HELLO OSPF_DEAD OSPF_COST; do
	[ -z "${!k}" ] || [[ ${!k} =~ ^[0-9]{1,5}$ ]] || die "$k must be a number: '${!k}'"
done
[ -z "$OSPF_HELLO" ] || { [ "$OSPF_HELLO" -ge 1 ] && [ "$OSPF_HELLO" -le 65535 ]; } || die "OSPF_HELLO must be 1 to 65535 seconds: '$OSPF_HELLO'"
[ -z "$OSPF_DEAD" ] || { [ "$OSPF_DEAD" -ge 1 ] && [ "$OSPF_DEAD" -le 65535 ]; } || die "OSPF_DEAD must be 1 to 65535 seconds: '$OSPF_DEAD'"
[ -z "$OSPF_COST" ] || { [ "$OSPF_COST" -ge 1 ] && [ "$OSPF_COST" -le 65535 ]; } || die "OSPF_COST must be 1 to 65535: '$OSPF_COST'"
if [ -n "$OSPF_HELLO$OSPF_DEAD" ]; then
	[ "${OSPF_DEAD:-40}" -gt "${OSPF_HELLO:-10}" ] || die "OSPF_DEAD (${OSPF_DEAD:-40}) must be longer than OSPF_HELLO (${OSPF_HELLO:-10}); the defaults are 40 and 10"
fi
case "$OSPF_BFD" in "" | yes | no) ;; *) die "OSPF_BFD must be yes or no: '$OSPF_BFD'" ;; esac
for k in OSPF_BFD_INTERVAL OSPF_BFD_MULTIPLIER; do
	[ -z "${!k}" ] || [[ ${!k} =~ ^[0-9]{1,5}$ ]] || die "$k must be a number: '${!k}'"
done
[ -z "$OSPF_BFD_INTERVAL" ] || { [ "$OSPF_BFD_INTERVAL" -ge 10 ] && [ "$OSPF_BFD_INTERVAL" -le 60000 ]; } || die "OSPF_BFD_INTERVAL must be 10 to 60000 ms: '$OSPF_BFD_INTERVAL'"
[ -z "$OSPF_BFD_MULTIPLIER" ] || { [ "$OSPF_BFD_MULTIPLIER" -ge 2 ] && [ "$OSPF_BFD_MULTIPLIER" -le 255 ]; } || die "OSPF_BFD_MULTIPLIER must be 2 to 255: '$OSPF_BFD_MULTIPLIER'"
if [ "$HA" = 1 ]; then need_set NODE_LOOPBACK; fi
TRANSIT_NET=$(netof "$TRANSIT_IP" "$TRANSIT_PREFIX")
T=$TRANSIT_IF
# the access interface: a NIC (vlan, or auth_only with a NIC given), the tunnel bridge, or none (auth_only without ACCESS_IF)
A='' ACCESS_PHYS=no BRIDGE_NET=no
if [ "$ACCESS_SIDE" = yes ]; then
	A=$ACCESS_IF
	if [ "$TUNNEL_ON" = yes ]; then
		# the daemon makes the bridge (TUNNEL_MANAGE_BRIDGE=yes, default); with no, networkd makes it and the daemon only uses it
		[ "$TUNNEL_MANAGE_BRIDGE" = yes ] || BRIDGE_NET=yes
	else
		ACCESS_PHYS=yes
		[ -z "$ACCESS_VLAN" ] || A=$ACCESS_IF.$ACCESS_VLAN
	fi
fi
# the address(es) the APs send GRE to: TWAG_IP (floating on a pair) unless TUNNEL_LOCAL_IP is another /32 on a single node
TUN_EXTRA=''
[ "$TUNNEL_ON" != yes ] || [ "$TUNNEL_LOCAL_IP" = "$TWAG_IP" ] || TUN_EXTRA=$TUNNEL_LOCAL_IP
# the source of the routes OSPF installs: the node loopback on a pair node (it holds no service /32 until it is
# active), else the floating address
SRC=${NODE_LOOPBACK:-$TWAG_IP}
SRC_ADDRS="$TWAG_IP ${NODE_LOOPBACK:-} $TUN_EXTRA"
BFD_PROFILE=easyagw # the BFD timers of the transit link (OSPF_BFD=yes)

# --- the files
ST=$(mktemp -d)
trap 'rm -rf -- "$ST"' EXIT
cat >"$ST/keep-foreign.conf" <<'X'
# FRR (OSPF) and the EasyAGW daemon install routes and rules of their own: never flush them.
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
X
printf '[NetDev]\nName=twag0\nKind=dummy\n' >"$ST/twag0.netdev"
{
	echo "# The floating service /32 (RADIUS and CoA), announced into OSPF area $OSPF_AREA (EasyAGW, $NODE_NAME)"
	printf '[Match]\nName=twag0\n\n[Network]\nConfigureWithoutCarrier=yes\n'
	if [ "$HA" = 1 ]; then
		echo "# HA node: TWAG_IP comes from the HA controller (/run/systemd/network/10-twag0.network.d) on the active node only"
	else
		echo "Address=$TWAG_IP/32"
		[ -z "$TUN_EXTRA" ] || { echo "# The tunnel endpoint (TUNNEL_LOCAL_IP): a second /32 on this dummy, announced like TWAG_IP"; echo "Address=$TUN_EXTRA/32"; }
	fi
} >"$ST/twag0.network"
if [ -n "$NODE_LOOPBACK" ]; then
	printf '[NetDev]\nName=dummy-node\nKind=dummy\n' >"$ST/dummy-node.netdev"
	{
		echo "# This node's own /32 (a passive OSPF stub; S2a and STa source, and the source of its OSPF-learned routes)"
		printf '[Match]\nName=dummy-node\n\n[Network]\nConfigureWithoutCarrier=yes\nAddress=%s/32\n' "$NODE_LOOPBACK"
	} >"$ST/dummy-node.network"
fi
# the access side: no address on the NIC. The daemon answers DHCP and ARP for the virtual gateway with raw sockets.
if [ "$ACCESS_PHYS" = yes ]; then
	if [ -n "$ACCESS_VLAN" ]; then
		printf '[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=%s\n' "$A" "$ACCESS_VLAN" >"$ST/access.netdev"
		{
			echo "# The access NIC: only the VLAN sub-interface $A is used"
			printf '[Match]\nName=%s\n\n[Network]\nVLAN=%s\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\nIPv4ReversePathFilter=no\n' "$ACCESS_IF" "$A"
		} >"$ST/access-parent.network"
	fi
	{
		echo "# The access side: the access points' VLAN. No address; the gateway answers for $ACCESS_GATEWAY_IP itself."
		printf '[Match]\nName=%s\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\nIPv4ReversePathFilter=no\n' "$A"
	} >"$ST/access.network"
elif [ "$BRIDGE_NET" = yes ]; then
	printf '[NetDev]\nName=%s\nKind=bridge\n' "$A" >"$ST/access.netdev"
	{
		echo "# The tunnel bridge (TUNNEL_MANAGE_BRIDGE=no): networkd owns it, the daemon adds the GRE ports. No address."
		printf '[Match]\nName=%s\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\nIPv4ReversePathFilter=no\n' "$A"
	} >"$ST/access.network"
fi
{
	echo "# Transit: the OSPF link ($T)"
	printf '[Match]\nName=%s\n\n[Network]\nAddress=%s/%s\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' "$T" "$TRANSIT_IP" "$TRANSIT_PREFIX"
	echo
	echo "# Traffic sourced from the service /32s leaves on transit (table $TRANSIT_TABLE), except to the OSPF networks and"
	echo "# transit itself (main: OSPF routes). Only these sources: the daemon's own rules (table $GTP_TABLE) carry the UE traffic."
	printf '[Route]\nGateway=%s\nTable=%s\n' "$TRANSIT_GW" "$TRANSIT_TABLE"
	for s in $SRC_ADDRS; do
		for n in $OSPF_IMPORT_NETS; do printf '\n[RoutingPolicyRule]\nFrom=%s/32\nTo=%s\nTable=main\nPriority=90\n' "$s" "$n"; done
		printf '\n[RoutingPolicyRule]\nFrom=%s/32\nTo=%s\nTable=main\nPriority=91\n' "$s" "$TRANSIT_NET"
		printf '\n[RoutingPolicyRule]\nFrom=%s/32\nTable=%s\nPriority=100\n' "$s" "$TRANSIT_TABLE"
	done
} >"$ST/transit.network"
if [ -n "$TRANSIT_MTU" ]; then
	{
		echo "# The transit network may have another MTU than this NIC; OSPF on $T has ip ospf mtu-ignore for the mismatch."
		printf '[Link]\nMTUBytes=%s\n' "$TRANSIT_MTU"
	} >"$ST/transit-mtu.conf"
fi
{
	if [ "$ACCESS_SIDE" = yes ]; then
		echo "# The EasyAGW gateway (deploy/network.sh): forwarding on for the UE traffic between gtp0 and the access side."
		echo "# net.ipv4.conf.all.rp_filter is 0 because the kernel uses the larger of all and the interface; the access"
		echo "# interface is set to 0 by networkd (IPv4ReversePathFilter=no), the other interfaces keep their own value."
		echo "net.ipv4.ip_forward = 1"
		echo "net.ipv4.conf.all.rp_filter = 0"
	else
		echo "# The EasyAGW gateway (deploy/network.sh): auth_only without an access NIC carries no user traffic, so no forwarding."
		echo "# net.ipv4.conf.all.rp_filter is 0 because the kernel uses the larger of all and the interface (UE traffic of an SSID"
		echo "# that the daemon's live config puts in another mode)."
		echo "net.ipv4.conf.all.rp_filter = 0"
	fi
} >"$ST/sysctl.conf"
{
	echo "! EasyAGW, $NODE_NAME (deploy/network.sh). OSPF area $OSPF_AREA on transit ($T), broadcast;"
	echo "! authentication and timers only when OSPF_AUTH_KEY, OSPF_HELLO, OSPF_DEAD and OSPF_COST are set. Announced: only the service /32 and this node's loopback. Never management."
	cat <<'X'
frr defaults traditional
X
	echo "hostname $NODE_NAME"
	cat <<'X'
log syslog informational
service integrated-vtysh-config
!
! Import: install only /32s of the service networks from OSPF; everything else (management, a default
! route, other networks, the Wi-Fi pool) is denied.
X
	n=5
	for p in $OSPF_DENY_NETS ${WIFI_POOL:-}; do echo "ip prefix-list OSPF-DENY seq $n permit $p le 32"; n=$((n + 5)); done
	n=5
	for p in $OSPF_IMPORT_NETS; do echo "ip prefix-list SVC-NETS seq $n permit $p ge 32"; n=$((n + 5)); done
	echo "!"
	if [ -n "$OSPF_DENY_NETS${WIFI_POOL:-}" ]; then printf 'route-map OSPF-IMPORT deny 10\n match ip address prefix-list OSPF-DENY\nexit\n'; fi
	printf 'route-map OSPF-IMPORT permit 20\n match ip address prefix-list SVC-NETS\n set src %s\nexit\n' "$SRC"
	printf 'route-map OSPF-IMPORT deny 30\nexit\n!\nip protocol ospf route-map OSPF-IMPORT\n'
	if [ "$OSPF_BFD" = yes ]; then
		echo "! BFD on the transit link (OSPF_BFD=yes): the router drops a dead node in interval x multiplier ms"
		printf 'bfd\n profile %s\n  detect-multiplier %s\n  transmit-interval %s\n  receive-interval %s\n exit\nexit\n!\n' \
			"$BFD_PROFILE" "${OSPF_BFD_MULTIPLIER:-3}" "${OSPF_BFD_INTERVAL:-1000}" "${OSPF_BFD_INTERVAL:-1000}"
	fi
	printf 'interface %s\n ip ospf area %s\n' "$T" "$OSPF_AREA"
	[ -z "$TRANSIT_MTU" ] || echo " ip ospf mtu-ignore"
	if [ -n "$OSPF_AUTH_KEY" ]; then
		# --print shows the file on a terminal or in a job log: never the key
		printf ' ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 %s\n' "$([ "$PRINT" = 1 ] && echo '********' || echo "$OSPF_AUTH_KEY")"
	fi
	[ -z "$OSPF_HELLO" ] || echo " ip ospf hello-interval $OSPF_HELLO"
	[ -z "$OSPF_DEAD" ] || echo " ip ospf dead-interval $OSPF_DEAD"
	[ -z "$OSPF_COST" ] || echo " ip ospf cost $OSPF_COST"
	[ "$OSPF_BFD" != yes ] || printf ' ip ospf bfd\n ip ospf bfd profile %s\n' "$BFD_PROFILE"
	printf ' ip ospf network broadcast\n ip ospf priority 0\nexit\n!\n'
	printf 'interface twag0\n ip ospf area %s\n ip ospf passive\nexit\n!\n' "$OSPF_AREA"
	if [ -n "$NODE_LOOPBACK" ]; then printf 'interface dummy-node\n ip ospf area %s\n ip ospf passive\nexit\n!\n' "$OSPF_AREA"; fi
	printf 'router ospf\n ospf router-id %s\n timers throttle lsa all 100\nexit\n!\nend\n' "$TRANSIT_IP"
} >"$ST/frr.conf"

# On a pair node the HA controller may keep one "ip ospf cost" line on twag0 in frr.conf (the floating cost). Carry it
# over into the new file, as the ePDG kit does for svc0.
OLD_FRR=${EASYAGW_FRR_CONF:-/etc/frr/frr.conf}
if [ "$HA" = 1 ] && [ -r "$OLD_FRR" ]; then
	cost=$(awk '$0=="interface twag0"{i=1;next} /^exit/{i=0} i&&/^ ip ospf cost /{print; exit}' "$OLD_FRR")
	if [ -n "$cost" ]; then
		awk -v c="$cost" '{print} $0=="interface twag0"{i=1} i&&/^ ip ospf passive$/{print c; i=0}' "$ST/frr.conf" >"$ST/frr.conf.c"
		mv "$ST/frr.conf.c" "$ST/frr.conf"
		BASEF=$PREFIX/.base/etc/frr/frr.conf
		if [ "$DRY" = 0 ] && [ -e "$BASEF" ]; then
			nocost() { awk '$0=="interface twag0"{i=1} /^exit/{i=0} !(i&&/^ ip ospf cost /)' "$1"; }
			cmp -s <(nocost "$OLD_FRR") <(nocost "$BASEF") && cp "$OLD_FRR" "$BASEF"
		fi
	fi
fi

# --- the firewall (FIREWALL=yes): its own nftables table, policy accept, so it never closes a port the host needs (SSH,
# management, OSPF, BFD). It opens the gateway's flows to their sources only and drops the same flows from anywhere else.
FW_NFT=/etc/nftables.d/easyagw.nft FW_UNIT=easyagw-fw.service
setlist() { local IFS=,; echo "$*" | sed 's/,/, /g'; }
if [ "$FIREWALL" = yes ]; then
	{
		echo "# EasyAGW (deploy/network.sh): the gateway's own flows. Policy accept; only these flows are filtered."
		echo "table inet easyagw_fw"
		echo "delete table inet easyagw_fw"
		echo "table inet easyagw_fw {"
		# shellcheck disable=SC2086
		echo "	set ap_nets { type ipv4_addr; flags interval; elements = { $(setlist $AP_SUBNETS) } }"
		# shellcheck disable=SC2086
		[ "$TUNNEL_ON" != yes ] || echo "	set tunnel_srcs { type ipv4_addr; flags interval; elements = { $(setlist $TUNNEL_ALLOWED_SOURCES) } }"
		echo "	chain input {"
		echo "		type filter hook input priority 0; policy accept;"
		echo "		# RADIUS authentication and accounting: from the access points only"
		echo "		udp dport { 1812, 1813 } ip saddr @ap_nets accept"
		echo "		udp dport { 1812, 1813 } drop"
		if [ "$RADSEC_ENABLED" = yes ]; then
			echo "		# RadSec (RADIUS over TLS): from the access points / controllers only"
			echo "		tcp dport $RADSEC_PORT ip saddr @ap_nets accept"
			echo "		tcp dport $RADSEC_PORT drop"
		fi
		if [ "$TUNNEL_ON" = yes ]; then
			echo "		# SoftGRE / EoGRE (IP protocol 47) and the keepalive ping, to the tunnel address, from the allowed networks only"
			echo "		ip daddr $TUNNEL_LOCAL_IP ip protocol gre ip saddr @tunnel_srcs accept"
			echo "		ip daddr $TUNNEL_LOCAL_IP icmp type echo-request ip saddr @tunnel_srcs accept"
			echo "		ip daddr $TUNNEL_LOCAL_IP ip protocol { gre, icmp } drop"
		fi
		echo "	}"
		echo "	chain output {"
		echo "		type filter hook output priority 0; policy accept;"
		echo "		# CoA / Disconnect-Request to the access points"
		echo "		udp dport 3799 accept"
		echo "	}"
		echo "}"
	} >"$ST/easyagw.nft"
	cat >"$ST/easyagw-fw.service" <<X
[Unit]
Description=EasyAGW firewall (nftables table easyagw_fw)
Documentation=https://github.com/Easy5GCore/EasyAGW
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $FW_NFT
ExecReload=/usr/sbin/nft -f $FW_NFT
ExecStop=-/usr/sbin/nft delete table inet easyagw_fw

[Install]
WantedBy=multi-user.target
X
fi

NETD=/etc/systemd/network
FILES=(
	"/etc/systemd/networkd.conf.d/10-keep-foreign.conf|keep-foreign.conf|0644"
	"$NETD/10-twag0.netdev|twag0.netdev|0644"
	"$NETD/10-twag0.network|twag0.network|0644"
	"$NETD/20-$T.network|transit.network|0644"
	"/etc/sysctl.d/90-easyagw.conf|sysctl.conf|0644"
	"/etc/frr/frr.conf|frr.conf|0640|frr:frr"
)
if [ "$ACCESS_PHYS" = yes ] || [ "$BRIDGE_NET" = yes ]; then FILES+=("$NETD/15-$A.network|access.network|0644"); fi
if [ "$ACCESS_PHYS" = yes ] && [ -n "$ACCESS_VLAN" ]; then FILES+=("$NETD/10-$A.netdev|access.netdev|0644" "$NETD/15-$ACCESS_IF.network|access-parent.network|0644"); fi
if [ "$BRIDGE_NET" = yes ]; then FILES+=("$NETD/10-$A.netdev|access.netdev|0644"); fi
[ -z "$NODE_LOOPBACK" ] || FILES+=("$NETD/10-dummy-node.netdev|dummy-node.netdev|0644" "$NETD/10-dummy-node.network|dummy-node.network|0644")
[ -z "$TRANSIT_MTU" ] || FILES+=("$NETD/20-$T.network.d/40-mtu.conf|transit-mtu.conf|0644")
[ "$FIREWALL" != yes ] || FILES+=("$FW_NFT|easyagw.nft|0640" "/etc/systemd/system/$FW_UNIT|easyagw-fw.service|0644")

if [ "$DRY" = 1 ]; then
	if [ -n "$OUT" ]; then out_files "$OUT"; say "rendered into $OUT"; exit 0; fi
	if [ "$PRINT" = 1 ]; then print_files; exit 0; fi
	say "dry run: $NODE_NAME, transit $TRANSIT_IP/$TRANSIT_PREFIX on $T, access ${A:-none} (mode $ACCESS_MODE), HA=$HA"
	report_files
	exit 0
fi

# --- apply
ip link show dev "$T" >/dev/null 2>&1 || die "TRANSIT_IF $T is not an interface of this host"
[ "$ACCESS_PHYS" = no ] || ip link show dev "$ACCESS_IF" >/dev/null 2>&1 || die "ACCESS_IF $ACCESS_IF is not an interface of this host"
apt_need vtysh:frr
# The frr package's own stock frr.conf (comments and the syslog line only) is not a hand edit: take it as the kit's base so
# the first render replaces it instead of keeping it as frr.conf.new.
FRRBASE=$PREFIX/.base/etc/frr/frr.conf
if [ "$DRY" = 0 ] && [ -e /etc/frr/frr.conf ] && [ ! -e "$FRRBASE" ] && ! grep -qvE '^[[:space:]]*(#|$|log syslog informational$)' /etc/frr/frr.conf; then
	install -d -m 0755 "$(dirname "$FRRBASE")"
	cp -p /etc/frr/frr.conf "$FRRBASE"
fi
put_all
MTUF=$NETD/20-$T.network.d/40-mtu.conf
if [ -z "$TRANSIT_MTU" ] && [ -e "$MTUF" ] && [ -e "$PREFIX/.base$MTUF" ] && cmp -s "$MTUF" "$PREFIX/.base$MTUF"; then
	rm -f "$MTUF" "$PREFIX/.base$MTUF"
	CHANGED=$((CHANGED + 1)) CHANGED_FILES+=("$MTUF")
fi

net_changed=0 frr_changed=0
changed '/etc/systemd/*' && net_changed=1
changed '/etc/frr/*' && frr_changed=1
if grep -q '^ospfd=no' /etc/frr/daemons 2>/dev/null; then
	sed -i 's/^ospfd=no/ospfd=yes/' /etc/frr/daemons
	frr_changed=1
fi
if [ "$OSPF_BFD" = yes ] && grep -q '^bfdd=no' /etc/frr/daemons 2>/dev/null; then
	sed -i 's/^bfdd=no/bfdd=yes/' /etc/frr/daemons
	frr_changed=1
fi
if changed '/etc/sysctl.d/*'; then sysctl -q -p /etc/sysctl.d/90-easyagw.conf || echo "warning: sysctl did not apply (an interface that does not exist yet?); networkd and the next boot set it" >&2; fi
if [ "$net_changed" = 1 ]; then
	if changed '/etc/systemd/networkd.conf.d/*'; then
		say "restarting systemd-networkd (networkd.conf.d is read at start only)"
		systemctl restart systemd-networkd
		sleep 2
	fi
	[ -z "$TRANSIT_MTU" ] || ip link set dev "$T" mtu "$TRANSIT_MTU"
	networkctl reload
	# shellcheck disable=SC2086
	networkctl reconfigure "$T" twag0 ${A:+$A} ${ACCESS_VLAN:+$ACCESS_IF} ${NODE_LOOPBACK:+dummy-node} >/dev/null 2>&1 || true
fi
# the firewall: checked before it is loaded; FIREWALL=no takes the table and its files away
if [ "$FIREWALL" = yes ]; then
	apt_need nft:nftables
	if changed "$FW_NFT" || changed "/etc/systemd/system/$FW_UNIT" || ! systemctl is-active -q "$FW_UNIT"; then
		nft -c -f "$FW_NFT" || die "$FW_NFT does not parse (the file is written; the firewall was not loaded)"
		systemctl daemon-reload
		systemctl enable -q "$FW_UNIT"
		systemctl restart "$FW_UNIT"
		echo "loaded the nftables table easyagw_fw"
	fi
elif [ -e "$PREFIX/.base$FW_NFT" ]; then
	systemctl disable --now "$FW_UNIT" >/dev/null 2>&1 || true
	nft delete table inet easyagw_fw >/dev/null 2>&1 || true
	rm -f "$FW_NFT" "/etc/systemd/system/$FW_UNIT" "$PREFIX/.base$FW_NFT" "$PREFIX/.base/etc/systemd/system/$FW_UNIT"
	systemctl daemon-reload
	echo "removed the nftables table easyagw_fw (FIREWALL=no)"
fi
if [ "$frr_changed" = 1 ]; then
	vtysh -C -f /etc/frr/frr.conf >/dev/null || die "/etc/frr/frr.conf does not parse (the file is written; FRR was not restarted)"
fi
systemctl enable -q frr
# FRR is never reloaded here: a reload re-applies the whole configuration and can flush what zebra learned.
transit_changed=0
changed "$NETD/20-$T.*" && transit_changed=1
changed '/etc/systemd/networkd.conf.d/*' && transit_changed=1
if [ "$frr_changed" = 1 ] || { [ "$transit_changed" = 1 ] && systemctl is-active -q frr; }; then
	echo "warning: restarting FRR: the OSPF adjacency drops for a few seconds" >&2
	systemctl restart frr
fi
say "network done ($NODE_NAME, transit $TRANSIT_IP/$TRANSIT_PREFIX on $T, access ${A:-none}; $CHANGED files written, $KEPT kept)"
if [ "$HA" = 1 ]; then
	echo "Pair node: TWAG_IP is added by the HA controller on the active node (see README, HA pair)."
fi
