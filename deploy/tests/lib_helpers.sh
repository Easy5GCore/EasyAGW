#!/usr/bin/env bash
# The address helpers of lib.sh.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"
# shellcheck source=../lib.sh
. "$D/lib.sh"
eq() { [ "$1" = "$2" ] || fail "expected '$2', got '$1' ($3)"; }
eq "$(mask2prefix 255.255.255.0)" 24 mask24
eq "$(mask2prefix 255.255.252.0)" 22 mask22
eq "$(mask2prefix 255.255.255.255)" 32 mask32
if mask2prefix 255.0.255.0 >/dev/null; then fail "a non-contiguous mask"; fi
eq "$(netof 10.10.60.7 24)" 10.10.60.0/24 netof
eq "$(netof 192.0.2.130 25)" 192.0.2.128/25 netof25
in_cidr 10.10.60.1 10.10.60.0/24 || fail "in_cidr inside"
if in_cidr 10.10.61.1 10.10.60.0/24; then fail "in_cidr outside"; fi
ipv4 192.0.2.1 || fail ipv4
if ipv4 192.0.2.256; then fail "ipv4 256"; fi
if ipv4 192.0.2; then fail "ipv4 short"; fi
cidr4 192.0.2.0/24 || fail cidr4
if cidr4 192.0.2.0/33; then fail "cidr4 /33"; fi
echo ok
