#!/usr/bin/env bash
# What network.sh renders: its own tables, the rules that leave the UE traffic alone, the access side without an
# address, rp_filter off on the access side only, pair mode, and the OSPF key never printed.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"

site
out=$(net)
tr=$(file_of /etc/systemd/network/20-ens19.network <<<"$out")
# its own tables: 211 for the service sources, never the ePDG's 200, and not the daemon's 210
grep -q '^Table=211$' <<<"$tr" || fail "the transit table is not 211"
if grep -q '^Table=200$' <<<"$tr"; then fail "table 200 (the ePDG's) is used"; fi
if grep -q '^Table=210$' <<<"$tr"; then fail "table 210 (the daemon's GTP table) is used"; fi
# every rule is bound to a service source: no rule may catch UE traffic
rules=$(grep -c '^\[RoutingPolicyRule\]' <<<"$tr")
froms=$(grep -c '^From=' <<<"$tr")
[ "$rules" -gt 0 ] && [ "$rules" = "$froms" ] || fail "a routing rule has no From= ($rules rules, $froms From=)"
grep -q '^From=203.0.113.50/32$' <<<"$tr" || fail "no rule for TWAG_IP"
grep -q '^From=203.0.113.52/32$' <<<"$tr" || fail "no rule for NODE_LOOPBACK"
# standalone: twag0 holds TWAG_IP
file_of /etc/systemd/network/10-twag0.network <<<"$out" | grep -q '^Address=203.0.113.50/32$' || fail "twag0 has no TWAG_IP on a single node"
# the access side: VLAN sub-interface, no address, rp_filter off there
file_of /etc/systemd/network/10-ens20.60.netdev <<<"$out" | grep -q '^Id=60$' || fail "no VLAN netdev"
acc=$(file_of /etc/systemd/network/15-ens20.60.network <<<"$out")
grep -q '^IPv4ReversePathFilter=no$' <<<"$acc" || fail "rp_filter is not off on the access interface"
if grep -q '^Address=' <<<"$acc"; then fail "the access interface has an address"; fi
if file_of /etc/systemd/network/20-ens19.network <<<"$out" | grep -q 'ReversePathFilter'; then fail "rp_filter is touched on transit"; fi
sc=$(file_of /etc/sysctl.d/90-easyagw.conf <<<"$out")
grep -q '^net.ipv4.ip_forward = 1$' <<<"$sc" || fail "ip_forward is not on"
# frr: the pool is denied, the loopback is the route source, twag0 and dummy-node are passive
fr=$(file_of /etc/frr/frr.conf <<<"$out")
grep -q 'OSPF-DENY seq 5 permit 10.10.60.0/24 le 32' <<<"$fr" || fail "the Wi-Fi pool is not denied"
grep -q ' set src 203.0.113.52$' <<<"$fr" || fail "the route source is not the node loopback"
grep -q '^interface twag0$' <<<"$fr" || fail "twag0 is not in OSPF"
# no VLAN: the NIC itself
site -ACCESS_VLAN
out=$(net)
file_of /etc/systemd/network/15-ens20.network <<<"$out" | grep -q '^IPv4ReversePathFilter=no$' || fail "no VLAN: the NIC is not the access interface"
grep -q '^### /etc/systemd/network/10-ens20.60.netdev' <<<"$out" && fail "a VLAN netdev without a VLAN"
# pair mode: no TWAG_IP on twag0 (the controller adds it)
site NODE_ID=a
out=$(net)
tw=$(file_of /etc/systemd/network/10-twag0.network <<<"$out")
if grep -q '^Address=' <<<"$tw"; then fail "pair mode: twag0 holds an address"; fi
grep -q 'HA controller' <<<"$tw" || fail "pair mode: no controller note"
site
out=$(net --ha)
if file_of /etc/systemd/network/10-twag0.network <<<"$out" | grep -q '^Address='; then fail "--ha: twag0 holds an address"; fi
# the OSPF key is never printed, but reaches the real file
site 'OSPF_AUTH_KEY=s3cretKey' OSPF_HELLO=2 OSPF_DEAD=8 OSPF_COST=25
out=$(net)
if grep -q s3cretKey <<<"$out"; then fail "--print shows the OSPF key"; fi
grep -q ' ip ospf hello-interval 2$' <<<"$out" || fail "no hello interval"
mkdir "$T/out"
EASYCORE_MANAGED_BY=easymanager "$D/network.sh" --site "$T/site.env" --out "$T/out" >/dev/null 2>&1
grep -q ' md5 s3cretKey$' "$T/out/etc/frr/frr.conf" || fail "the rendered frr.conf lacks the key"
# BFD
site OSPF_BFD=yes OSPF_BFD_INTERVAL=500 OSPF_BFD_MULTIPLIER=4
out=$(net)
grep -q '^  transmit-interval 500$' <<<"$out" && grep -q '^  detect-multiplier 4$' <<<"$out" || fail "BFD profile"
# transit MTU
site TRANSIT_MTU=1400
out=$(net); grep -q '^MTUBytes=1400$' <<<"$out" || fail "transit MTU"
echo ok
