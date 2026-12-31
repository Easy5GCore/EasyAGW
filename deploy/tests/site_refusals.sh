#!/usr/bin/env bash
# The site file's refusals: every wrong value stops install.sh and network.sh before they write anything.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"

site
out=$(inst); grep -q '^### /etc/easyagw/config.yaml' <<<"$out" || fail "the example site file does not render"
out=$(net); grep -q '^### /etc/frr/frr.conf' <<<"$out" || fail "the example site file does not render the network"

# unknown key
site FOO=1
out=$(inst); grep -q 'unknown setting FOO' <<<"$out" || fail "an unknown key was accepted"
# install.sh refusals
refuse inst "a 1-digit MNC" MNC=1
refuse inst "a 4-digit MNC" MNC=0101
refuse inst "a 2-digit MCC" MCC=01
refuse inst "TWAG_IP = AAA_IP" AAA_IP=203.0.113.50
refuse inst "a non-IP TWAG_IP" TWAG_IP=203.0.113.300
refuse inst "S2A_SOURCE=other" S2A_SOURCE=other
refuse inst "STA_IDENTITY=other" STA_IDENTITY=other
refuse inst "a non-contiguous netmask" ACCESS_NETMASK=255.0.255.0
refuse inst "a /31 netmask" ACCESS_NETMASK=255.255.255.254
refuse inst "VLAN 0" ACCESS_VLAN=0
refuse inst "VLAN 4095" ACCESS_VLAN=4095
refuse inst "a gateway outside the pool" WIFI_POOL=10.10.61.0/24
refuse inst "a short RADIUS secret" RADIUS_SECRET=short
refuse inst "a RADIUS secret with a quote" 'RADIUS_SECRET=abc"defghij'
refuse inst "AP_SUBNETS not CIDR" AP_SUBNETS=192.0.2.1
refuse inst "the same table twice" GTP_TABLE=211
refuse inst "a bad APN" DEFAULT_APN=-bad
refuse inst "NODE_ID c" NODE_ID=c
refuse inst "S2A_SOURCE=node without a loopback" -NODE_LOOPBACK
# a bad value that an empty value cannot clear: an empty line keeps the default, never an unset key
site -NODE_LOOPBACK S2A_SOURCE=service STA_IDENTITY=shared
out=$(inst); grep -q '^### /etc/easyagw/config.yaml' <<<"$out" || fail "service/shared without a loopback must render"
# network.sh refusals
refuse net "TRANSIT_IF = ACCESS_IF" TRANSIT_IF=ens20
refuse net "a transit prefix of 31" TRANSIT_PREFIX=31
refuse net "an MTU of 100" TRANSIT_MTU=100
refuse net "OSPF_HELLO 0" OSPF_HELLO=0
refuse net "dead not above hello" OSPF_HELLO=10 OSPF_DEAD=10
refuse net "an OSPF key over 16 characters" 'OSPF_AUTH_KEY=12345678901234567'
refuse net "OSPF_BFD on" OSPF_BFD=on
refuse net "a bad import net" OSPF_IMPORT_NETS=203.0.113.0
refuse net "HA without a loopback" NODE_ID=a -NODE_LOOPBACK
echo ok
