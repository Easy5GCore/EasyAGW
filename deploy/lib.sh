# shellcheck shell=bash disable=SC2034
# Shared by install.sh, network.sh, api.sh and backup tests (sourced, never run): the site file, the address
# checks, and the one rule for writing a file: a target edited by hand is kept and the new version is written
# next to it as <file>.new (the last installed version is under $PREFIX/.base).
#
# Patterns taken from Easy5GCore/EasyCore-ePDG deploy/lib.sh (the same owner, the same rules).

PROG=$(basename "$0")
PREFIX=${PREFIX:-/opt/easyagw}
die() { echo "$PROG: $*" >&2; exit 1; }
say() { echo "== $*"; }

# --- ownership: when EasyManager owns this node (/etc/easyagw-api/owner.json, written by easyagw-api when an owner
# claims it), the scripts that change the host refuse, so a hand run cannot undo what the owner set. EasyManager's
# API runs them with EASYCORE_MANAGED_BY=easymanager. Read-only runs (--dry-run, --print) are never blocked. This is a
# guard against mistakes, not a security boundary: root can always release the owner.
EASYAGW_API_ETC=${EASYAGW_API_ETC:-/etc/easyagw-api}
OWNER_FILE=${OWNER_FILE:-$EASYAGW_API_ETC/owner.json}
RELEASE_OWNER=${RELEASE_OWNER:-0}
owner_field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" "$OWNER_FILE" | head -n 1; }
owner_guard() {
	[ -e "$OWNER_FILE" ] || return 0
	[ "${EASYCORE_MANAGED_BY:-}" != easymanager ] || return 0
	if [ "$RELEASE_OWNER" = 1 ]; then
		[ "$(id -u)" = 0 ] || die "--release-owner needs root"
		echo "$PROG: releasing the owner $(owner_field manager_name) ($(owner_field manager_url)): this node is standalone again" >&2
		logger -t easyagw-kit -p authpriv.notice "owner released by $PROG --release-owner (was $(owner_field manager_name))" 2>/dev/null || true
		rm -f "$OWNER_FILE"
		return 0
	fi
	die "Managed by EasyManager $(owner_field manager_name) ($(owner_field manager_url)). Make this change there, or run with --release-owner as root to take the gateway back."
}

# --- claim at birth: the owner preseed. EasyManager makes the node's seed with a verifier of a secret it keeps
# (the secret itself is never on the node). install.sh --owner-preseed FILE puts the verifier where the API reads it on its
# first start (root, 0600), and the API turns it into the node's offer and shreds it.
owner_preseed_install() { # owner_preseed_install FILE
	local src=$1 dst=$EASYAGW_API_ETC/owner-preseed.json
	[ -f "$src" ] || die "--owner-preseed: no such file $src"
	[ ! -e "$OWNER_FILE" ] || die "--owner-preseed: this node is owned already ($OWNER_FILE): release it first"
	if ! grep -q '"product": *"easyagw"' "$src" || ! grep -q '"verifier"' "$src"; then die "--owner-preseed: $src is not an easyagw owner preseed"; fi
	if [ "${DRY:-0}" = 1 ]; then echo "would install the owner preseed $src as $dst (root, 0600) and remove $src"; return 0; fi
	install -d -m 0700 "$EASYAGW_API_ETC"
	install -m 0600 -o root -g root "$src" "$dst"
	shred -u "$src" 2>/dev/null || rm -f "$src"
	echo "owner preseed installed ($dst): the management API takes it on its first start, and EasyManager claims the node"
}

# --- the site file: KEY=VALUE lines, only the known keys (it is read, never executed)
SITE_KEYS="TWAG_IP NODE_LOOPBACK AAA_IP AAA_PORT PGW_GTPC_IP PGW_GTPU_IP MCC MNC DEFAULT_APN S2A_SOURCE STA_IDENTITY
 ACCESS_IF ACCESS_VLAN ACCESS_GATEWAY_IP ACCESS_NETMASK ACCESS_DNS DHCP_LEASE_SEC WIFI_POOL RADIUS_SECRET AP_SUBNETS GTP_TABLE
 NODE_NAME TRANSIT_IF TRANSIT_IP TRANSIT_PREFIX TRANSIT_GW TRANSIT_MTU TRANSIT_TABLE OSPF_AREA OSPF_IMPORT_NETS OSPF_DENY_NETS
 OSPF_AUTH_KEY OSPF_HELLO OSPF_DEAD OSPF_COST OSPF_BFD OSPF_BFD_INTERVAL OSPF_BFD_MULTIPLIER
 MGMT_IP NODE_ID PEER_NODE_NAME PEER_MGMT_IP PEER_TRANSIT_IP PEER_LOOPBACK
 ACCESS_MODE DHCP_INTERFACE_MTU AUTH_ONLY_SESSION_TIMEOUT
 RADSEC_ENABLED RADSEC_LISTEN RADSEC_CERT RADSEC_KEY RADSEC_CLIENT_CA RADSEC_REQUIRE_CLIENT_CERT
 TUNNEL_ENABLED TUNNEL_LOCAL_IP TUNNEL_ALLOWED_SOURCES TUNNEL_IDLE_TIMEOUT TUNNEL_INNER_VLAN TUNNEL_GRE_KEY TUNNEL_MTU
 TUNNEL_MANAGE_BRIDGE TUNNEL_PORT_ISOLATION TUNNEL_REFLECT_KEEPALIVE FIREWALL"
read_site() { # read_site FILE
	local k v line
	for k in $SITE_KEYS; do printf -v "$k" '%s' ''; done
	AAA_PORT=3868 DEFAULT_APN=wifi S2A_SOURCE=node STA_IDENTITY=node DHCP_LEASE_SEC=600 GTP_TABLE=210 TRANSIT_TABLE=211
	TRANSIT_PREFIX=24 OSPF_AREA=0.0.0.0 ACCESS_MODE=auth_only RADSEC_ENABLED=no RADSEC_LISTEN=0.0.0.0:2083
	RADSEC_CERT=/etc/easyagw/radsec/server.pem RADSEC_KEY=/etc/easyagw/radsec/server.key RADSEC_CLIENT_CA=/etc/easyagw/radsec/ap-ca.pem
	RADSEC_REQUIRE_CLIENT_CERT=yes TUNNEL_IDLE_TIMEOUT=300 TUNNEL_INNER_VLAN=0 TUNNEL_GRE_KEY=0 TUNNEL_MTU=1462
	TUNNEL_MANAGE_BRIDGE=yes TUNNEL_PORT_ISOLATION=yes TUNNEL_REFLECT_KEEPALIVE=yes FIREWALL=yes
	while IFS= read -r line || [ -n "$line" ]; do
		# split at the first "=": read with IFS="=" would drop the "=" a base64 value ends with
		k=${line%%=*} v=''
		[ "$k" = "$line" ] || v=${line#*=}
		k=$(printf '%s' "$k" | tr -d '[:space:]')
		case $k in '' | \#*) continue ;; esac
		v=${v%%#*}
		v=$(printf '%s' "$v" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/')
		case " ${SITE_KEYS//$'\n'/ } " in
		*" $k "*) [ -z "$v" ] || printf -v "$k" '%s' "$v" ;;
		*) die "unknown setting $k in $1" ;;
		esac
	done <"$1"
}

ipv4() {
	[[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
	local o
	for o in "${BASH_REMATCH[@]:1}"; do [ "$((10#$o))" -le 255 ] || return 1; done
}
cidr4() { # a.b.c.d/n
	[[ $1 =~ ^([0-9.]+)/([0-9]{1,2})$ ]] || return 1
	local a=${BASH_REMATCH[1]} p=${BASH_REMATCH[2]}
	ipv4 "$a" && [ "$((10#$p))" -le 32 ]
}
ip2int() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $((a << 24 | b << 16 | c << 8 | d)); }
netof() { # netof IP PREFIX -> the network address in CIDR form
	local m n
	m=$((0xFFFFFFFF << (32 - $2) & 0xFFFFFFFF))
	n=$(($(ip2int "$1") & m))
	printf '%d.%d.%d.%d/%d' $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255)) "$2"
}
in_cidr() { # in_cidr IP CIDR: is the address inside the network
	local p=${2#*/} m
	m=$((0xFFFFFFFF << (32 - p) & 0xFFFFFFFF))
	[ $(($(ip2int "$1") & m)) = $(($(ip2int "${2%/*}") & m)) ]
}
mask2prefix() { # 255.255.255.0 -> 24; fails for a non-contiguous mask
	ipv4 "$1" || return 1
	local v n=0 seen0=0 i
	v=$(ip2int "$1")
	for ((i = 31; i >= 0; i--)); do
		if [ $(((v >> i) & 1)) = 1 ]; then [ "$seen0" = 0 ] || return 1; n=$((n + 1)); else seen0=1; fi
	done
	echo "$n"
}
need_set() { # need_set KEY...: each must be non-empty
	local k
	for k in "$@"; do [ -n "${!k}" ] || die "$k is not set in $SITE"; done
}
need_ipv4() {
	local k
	for k in "$@"; do ipv4 "${!k}" || die "$k in $SITE is not an IPv4 address: '${!k}'"; done
}
uint_in() { # uint_in KEY MIN MAX
	[[ ${!1} =~ ^[0-9]{1,6}$ ]] && [ "${!1}" -ge "$2" ] && [ "${!1}" -le "$3" ] || die "$1 must be $2 to $3: '${!1}'"
}

uint_range() { # uint_range KEY MIN MAX: like uint_in, for values up to 10 digits (GRE key)
	[[ ${!1} =~ ^[0-9]{1,10}$ ]] && [ "${!1}" -ge "$2" ] && [ "${!1}" -le "$3" ] || die "$1 must be $2 to $3: '${!1}'"
}
yesno() { # yesno KEY...: each must be yes or no
	local k
	for k in "$@"; do case ${!k} in yes | no) ;; *) die "$k must be yes or no: '${!k}'" ;; esac; done
}
radsec_path() { # radsec_path KEY: an absolute path under /etc/easyagw/radsec/ (where the management API writes the files)
	[[ ${!1} =~ ^/etc/easyagw/radsec/[A-Za-z0-9._-]+$ ]] || die "$1 must be a file directly under /etc/easyagw/radsec/: '${!1}'"
}

# check_site: the checks every script runs (install.sh and network.sh). Sets MNC3, MNC_LENGTH, REALM, WLAN_REALM, and the derived
# TUNNEL_ON (yes/no), ACCESS_SIDE (yes when the daemon has an access interface: vlan, tunnel bridge, or an NIC given) and RADSEC_PORT.
check_site() {
	local d
	need_set TWAG_IP AAA_IP PGW_GTPC_IP MCC MNC RADIUS_SECRET AP_SUBNETS
	need_ipv4 TWAG_IP AAA_IP PGW_GTPC_IP
	[ -z "$PGW_GTPU_IP" ] || need_ipv4 PGW_GTPU_IP
	[ -z "$NODE_LOOPBACK" ] || need_ipv4 NODE_LOOPBACK
	[ "$TWAG_IP" != "$AAA_IP" ] || die "TWAG_IP and AAA_IP must be two addresses"
	[ "$TWAG_IP" != "$NODE_LOOPBACK" ] || die "TWAG_IP and NODE_LOOPBACK must be two addresses"
	uint_in AAA_PORT 1 65535
	[[ $MCC =~ ^[0-9]{3}$ ]] || die "MCC must be 3 digits: '$MCC'"
	[[ $MNC =~ ^[0-9]{2,3}$ ]] || die "MNC must be 2 or 3 digits (keep the leading zero): '$MNC'"
	[[ $DEFAULT_APN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$ ]] || die "DEFAULT_APN is not an APN: '$DEFAULT_APN'"
	case $S2A_SOURCE in service | node) ;; *) die "S2A_SOURCE must be service or node: '$S2A_SOURCE'" ;; esac
	case $STA_IDENTITY in shared | node) ;; *) die "STA_IDENTITY must be shared or node: '$STA_IDENTITY'" ;; esac
	if [ "$S2A_SOURCE" = node ] || [ "$STA_IDENTITY" = node ]; then
		need_set NODE_LOOPBACK # the node's own S2a GTP peer and Diameter identity
	fi
	# --- the access modes: auth_only needs no access NIC; tunnel makes the access interface a bridge of GRE ports; vlan needs the NIC
	case $ACCESS_MODE in auth_only | tunnel | vlan) ;; *) die "ACCESS_MODE must be auth_only, tunnel or vlan: '$ACCESS_MODE'" ;; esac
	yesno RADSEC_ENABLED RADSEC_REQUIRE_CLIENT_CERT TUNNEL_MANAGE_BRIDGE TUNNEL_PORT_ISOLATION TUNNEL_REFLECT_KEEPALIVE FIREWALL
	[ -z "$TUNNEL_ENABLED" ] || yesno TUNNEL_ENABLED
	TUNNEL_ON=no
	if [ "$ACCESS_MODE" = tunnel ]; then
		[ "$TUNNEL_ENABLED" != no ] || die "ACCESS_MODE=tunnel needs the tunnel terminator: TUNNEL_ENABLED must not be no"
		TUNNEL_ON=yes
	elif [ "$TUNNEL_ENABLED" = yes ]; then
		TUNNEL_ON=yes # tunnel is used by an AP group or an SSID of the daemon's live config
	fi
	if [ "$TUNNEL_ON" = yes ]; then
		[ -z "$ACCESS_VLAN" ] || die "ACCESS_VLAN cannot be used with the tunnel terminator: the access interface is a bridge of GRE ports (TUNNEL_INNER_VLAN is the tag inside the tunnel)"
		ACCESS_IF=${ACCESS_IF:-br-agw}
		TUNNEL_LOCAL_IP=${TUNNEL_LOCAL_IP:-$TWAG_IP}
		need_ipv4 TUNNEL_LOCAL_IP
		[ "$TUNNEL_LOCAL_IP" != "$NODE_LOOPBACK" ] || die "TUNNEL_LOCAL_IP and NODE_LOOPBACK must be two addresses"
		[ -z "$NODE_ID" ] || [ "$TUNNEL_LOCAL_IP" = "$TWAG_IP" ] || die "on a pair node TUNNEL_LOCAL_IP must be TWAG_IP (the floating address the HA controller moves); leave it empty"
		need_set TUNNEL_ALLOWED_SOURCES
		for d in $TUNNEL_ALLOWED_SOURCES; do cidr4 "$d" || die "TUNNEL_ALLOWED_SOURCES in $SITE: '$d' is not a network in CIDR form"; done
		uint_in TUNNEL_IDLE_TIMEOUT 0 86400
		uint_in TUNNEL_INNER_VLAN 0 4094
		uint_range TUNNEL_GRE_KEY 0 4294967295
		uint_in TUNNEL_MTU 576 9000
	fi
	[ "$ACCESS_MODE" != vlan ] || need_set ACCESS_IF
	ACCESS_SIDE=no
	if [ "$ACCESS_MODE" != auth_only ] || [ "$TUNNEL_ON" = yes ] || [ -n "$ACCESS_IF" ]; then
		ACCESS_SIDE=yes
		need_set ACCESS_IF ACCESS_GATEWAY_IP ACCESS_NETMASK
		need_ipv4 ACCESS_GATEWAY_IP ACCESS_NETMASK
		[[ $ACCESS_IF =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "ACCESS_IF is not an interface name: '$ACCESS_IF'"
		[ -z "$ACCESS_VLAN" ] || uint_in ACCESS_VLAN 1 4094
		ACCESS_PREFIX=$(mask2prefix "$ACCESS_NETMASK") || die "ACCESS_NETMASK is not a contiguous netmask: '$ACCESS_NETMASK'"
		[ "$ACCESS_PREFIX" -ge 8 ] && [ "$ACCESS_PREFIX" -le 30 ] || die "ACCESS_NETMASK must be a /8 to /30: '$ACCESS_NETMASK'"
		for d in $ACCESS_DNS; do ipv4 "$d" || die "ACCESS_DNS in $SITE: '$d' is not an IPv4 address"; done
	else
		[ -z "$ACCESS_VLAN" ] || die "ACCESS_VLAN needs ACCESS_IF (the NIC the VLAN sits on)"
	fi
	[ -z "$DHCP_INTERFACE_MTU" ] || uint_in DHCP_INTERFACE_MTU 576 9000
	[ -z "$AUTH_ONLY_SESSION_TIMEOUT" ] || uint_in AUTH_ONLY_SESSION_TIMEOUT 0 999999
	[[ $RADSEC_LISTEN =~ ^([0-9.]+):([0-9]{1,5})$ ]] || die "RADSEC_LISTEN must be IPv4:port: '$RADSEC_LISTEN'"
	RADSEC_PORT=${BASH_REMATCH[2]}
	ipv4 "${BASH_REMATCH[1]}" && [ "$RADSEC_PORT" -ge 1 ] && [ "$RADSEC_PORT" -le 65535 ] || die "RADSEC_LISTEN must be IPv4:port: '$RADSEC_LISTEN'"
	radsec_path RADSEC_CERT
	radsec_path RADSEC_KEY
	radsec_path RADSEC_CLIENT_CA
	uint_in DHCP_LEASE_SEC 60 86400
	for d in $AP_SUBNETS; do cidr4 "$d" || die "AP_SUBNETS in $SITE: '$d' is not a network in CIDR form"; done
	if [ -n "$WIFI_POOL" ]; then
		cidr4 "$WIFI_POOL" || die "WIFI_POOL must be a network in CIDR form: '$WIFI_POOL'"
		[ "$ACCESS_SIDE" = no ] || in_cidr "$ACCESS_GATEWAY_IP" "$WIFI_POOL" || die "ACCESS_GATEWAY_IP $ACCESS_GATEWAY_IP is not inside WIFI_POOL $WIFI_POOL"
	fi
	[ "${#RADIUS_SECRET}" -ge 8 ] && [ "${#RADIUS_SECRET}" -le 128 ] || die "RADIUS_SECRET must be 8 to 128 characters"
	[[ $RADIUS_SECRET =~ ^[A-Za-z0-9._+/=@%^~:,-]+$ ]] || die "RADIUS_SECRET may use letters, digits and . _ + / = @ % ^ ~ : , - only"
	uint_in GTP_TABLE 1 252
	uint_in TRANSIT_TABLE 1 252
	[ "$GTP_TABLE" != "$TRANSIT_TABLE" ] || die "GTP_TABLE and TRANSIT_TABLE must differ (the daemon's default route into gtp0 would clash with the transit default)"
	MNC3=$(printf '%03d' "$((10#$MNC))")
	MNC_LENGTH=${#MNC}
	REALM=epc.mnc$MNC3.mcc$MCC.3gppnetwork.org
	WLAN_REALM=wlan.mnc$MNC3.mcc$MCC.3gppnetwork.org
	[ -z "$NODE_ID" ] || case $NODE_ID in a | b) ;; *) die "NODE_ID must be a or b: '$NODE_ID'" ;; esac
	NODE_NAME=${NODE_NAME:-$(hostname -s)}
	[[ $NODE_NAME =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "NODE_NAME is not a host name: '$NODE_NAME'"
}

# --- the kit's source: a ref must name the commit the caller expects. A tag can be moved; the commit cannot.
git_() { git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
# resolve_pin REF COMMIT: prints the full commit of REF after checking that it is COMMIT (40 hex characters), or dies.
resolve_pin() {
	local ref=$1 want=$2 got
	[[ $want =~ ^[0-9a-f]{40}$ ]] || die "--commit must be the full 40-character commit the ref names"
	[[ $ref =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$ ]] && [[ $ref != *..* ]] || die "--ref is not a tag, branch or commit: '$ref'"
	got=$(git_ rev-parse --verify --quiet "$ref^{commit}") || die "$ref is not known to this checkout (fetch it first)"
	[ "$got" = "$want" ] || die "$ref names $got, not the expected $want: refusing"
	echo "$got"
}

# --- packages
apt_need() { # apt_need <command>:<package>...
	local pkgs=() p
	for p in "$@"; do command -v "${p%%:*}" >/dev/null || pkgs+=("${p#*:}"); done
	[ ${#pkgs[@]} -gt 0 ] || return 0
	command -v apt-get >/dev/null || die "install ${pkgs[*]} first"
	say "installing ${pkgs[*]}"
	apt-get update -q && NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${pkgs[@]}"
}

# --- writing files. FILES entries are "target|staged file|mode[|owner:group]"; staged files are under $ST.
# DRY=1 changes nothing (report_files, print_files, out_files). ADOPT=1 (--adopt) takes over files the kit never
# wrote (no .base copy), keeping each as <file>.pre-kit; a file the kit wrote and you edited since is still kept.
CHANGED=0 KEPT=0 CHANGED_FILES=() KEPT_FILES=()
put() { # put <target> <staged file> <mode> [owner:group]
	local dst=$1 new=$ST/$2 mode=$3 own=${4:-} base=$PREFIX/.base$1 opt=()
	[ -z "$own" ] || opt=(-o "${own%%:*}" -g "${own##*:}")
	# Only missing directories are made (0755): an existing one keeps its mode, so /etc/easyagw stays 0770 root:easyagw,
	# which the daemon needs to write config.yaml through its config API.
	local dd
	for dd in "$(dirname "$dst")" "$(dirname "$base")"; do [ -d "$dd" ] || install -d -m 0755 "$dd"; done
	if [ -e "$dst" ] && cmp -s "$new" "$dst"; then
		install -m 0644 "$new" "$base"
		rm -f "$dst.new"
		return
	fi
	if [ -e "$dst" ] && [ ! -e "$base" ] && [ "${ADOPT:-0}" = 1 ]; then
		cp -p "$dst" "$dst.pre-kit"
		echo "adopted $dst (the previous file is $dst.pre-kit)" >&2
	elif [ -e "$dst" ] && ! { [ -e "$base" ] && cmp -s "$dst" "$base"; }; then
		install -m "$mode" "${opt[@]}" "$new" "$dst.new"
		echo "kept your edited $dst; the new version is $dst.new" >&2
		KEPT=$((KEPT + 1))
		KEPT_FILES+=("$dst")
		return
	fi
	install -m "$mode" "${opt[@]}" "$new" "$dst"
	install -m 0644 "$new" "$base"
	rm -f "$dst.new"
	CHANGED=$((CHANGED + 1))
	CHANGED_FILES+=("$dst")
	echo "wrote $dst"
}
put_all() {
	local f dst src mode own
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src mode own <<<"$f"
		put "$dst" "$src" "$mode" "$own"
	done
}
changed() { # changed <glob>: was a target matching the glob written by put?
	local f
	for f in "${CHANGED_FILES[@]}"; do
		# shellcheck disable=SC2254
		case $f in $1) return 0 ;; esac
	done
	return 1
}
report_files() { # --dry-run: new / same / differs, with the diff
	local f dst src
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		if [ ! -e "$dst" ]; then echo "new: $dst"
		elif cmp -s "$ST/$src" "$dst"; then echo "same: $dst"
		else echo "differs: $dst"; diff -u "$dst" "$ST/$src" | sed 's/^/  /' || true; fi
	done
}
print_files() { # --print: every rendered file on standard output
	local f dst src
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		echo "### $dst"
		cat "$ST/$src"
	done
}
out_files() { # --out DIR: every rendered file under DIR, at its target path
	local f dst src
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		install -D -m 0644 "$ST/$src" "$1$dst"
	done
}

# --- builds: the daemon (easyagw) and the management API (easyagw-api) from one commit of this repository
KIT_STATE=${KIT_STATE:-/var/lib/easyagw-kit}
MGMT_MODULE=github.com/Easy5GCore/EasyAGW/mgmt
# build_source COMMIT VERSION OUTDIR: exports exactly COMMIT (git archive: no working-tree edits, no .git) and builds both
# binaries into OUTDIR. GOTOOLCHAIN=auto lets an older distribution Go fetch the toolchain go.mod asks for.
build_source() {
	local commit=$1 version=$2 out=$3 src short=${1:0:12}
	src=$(mktemp -d)
	mkdir -p "$out"
	git_ archive "$commit" | tar -x -C "$src"
	say "building easyagw and easyagw-api $version ($short)"
	(
		cd "$src"
		export HOME=${HOME:-/root} GOTOOLCHAIN=auto GOFLAGS=-buildvcs=false CGO_ENABLED=0
		make build VERSION="$version" COMMIT="$short" BIN_DIR="$out" >&2
		cd mgmt
		# The web UI (web/dist) is embedded in easyagw-api by go:embed; build it first so the binary carries it.
		# The npm download cache is kept beside the builds so a re-build does not fetch the packages again.
		if [ -f web/package.json ]; then
			say "building the web UI (mgmt/web)"
			( cd web && npm ci --no-audit --no-fund --no-progress --cache "$(dirname "$out")/npm-cache" && npm run build ) >&2
		fi
		go build -trimpath -ldflags "-s -w -X $MGMT_MODULE/internal/mgmt.Version=$version+$short" -o "$out/easyagw-api" ./cmd/easyagw-api >&2
	) || { rm -rf -- "$src"; die "the build failed (see above)"; }
	rm -rf -- "$src"
}
# bin_commit BINARY: the commit a daemon binary says it was built from (empty when it says none)
bin_commit() { "$1" -version 2>/dev/null | sed -n 's/^commit: //p' | head -n 1; }
