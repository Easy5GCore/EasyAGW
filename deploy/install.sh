#!/usr/bin/env bash
# Builds and installs the EasyAGW gateway on this host: the daemon (easyagw) and its management API (easyagw-api),
# both from one commit of this repository, with the daemon's config rendered from the site file.
#
#   sudo deploy/install.sh [--site FILE] [--ha] [--ref TAG --commit SHA | --binary FILE [--api-binary FILE]] [--dry-run | --print]
#   sudo deploy/install.sh --rollback
#
#   --site FILE   the host's settings (default /etc/easyagw-kit/site.env; start from deploy/site.env.example)
#   --ha          this host is a node of a gateway HA pair (also implied by NODE_ID in the site file): everything is
#                 installed and enabled, including the HA units and agw.yaml. Only once the node is paired
#                 (/etc/easyagw/node.yaml, written by the pairing): the daemon is tied to the controller (drop-in,
#                 easyagw-ha-active.target), TWAG_IP leaves the persistent networkd file, and the daemon runs only on the
#                 active node
#   --ref REF     build this tag, branch or commit of the checkout (fetched from origin when unknown). Needs --commit
#   --label TEXT  the version text to record for the build (default: the ref); an upgrade passes the tag it was asked for
#   --commit SHA  the full 40-character commit REF must name. The install is refused when it names another one: a tag
#                 can be moved, a commit cannot. Without --ref the checkout's HEAD is built (it must be clean)
#   --binary F    install this daemon binary instead of building one (a release bundle: no toolchain, no internet).
#                 --api-binary F does the same for the management API. With --commit the binary must say that commit
#   --config-only render and install the config, unit and module files from the site file; build and replace no binary
#                 (what the management API runs to apply site settings). With --ha on a paired node it is the complete pair
#                 converge (see --ha)
#   --rollback    put the previous build back (kept by the last upgrade) and restart the daemon
#   --dry-run     render the files into a temporary directory and show how they differ from the installed ones; build,
#                 write and start nothing
#   --print       as --dry-run, but print the rendered files (no root needed)
#   --no-api      do not install the management API (deploy/api.sh); it is skipped when run by EasyManager
#   --owner-preseed F  claim at birth: F is the owner preseed EasyManager made for this node (the verifier of a secret it
#                 keeps; the node never holds the secret). The management API takes it on its first start; F is shredded
#   --release-owner  as root: take this host back from EasyManager
#
# PREFIX (default /opt/easyagw) can be set in the environment. A file you edited by hand is kept: the new version is
# written next to it as <file>.new. The daemon's config is rendered from the site file; its live keys (the SSID
# table, the per-AP secrets, the log level) are kept from the installed file, because the daemon's config API owns them.
# shellcheck source-path=SCRIPTDIR disable=SC2034,SC2153
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/easyagw-kit/site.env
HA=0 DRY=0 PRINT=0 NOAPI=0 REF='' COMMIT='' BINARY='' APIBINARY='' ROLLBACK=0 PRESEED='' CONFIGONLY=0 LABEL=''
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--ha) HA=1; shift ;;
	--ref) REF=${2:?--ref needs a tag, branch or commit}; shift 2 ;;
	--commit) COMMIT=${2:?--commit needs the full commit}; shift 2 ;;
	--label) LABEL=${2:?--label needs a text}; shift 2 ;;
	--binary) BINARY=${2:?--binary needs a file}; shift 2 ;;
	--api-binary) APIBINARY=${2:?--api-binary needs a file}; shift 2 ;;
	--rollback) ROLLBACK=1; shift ;;
	--config-only) CONFIGONLY=1; NOAPI=1; shift ;;
	--dry-run) DRY=1; shift ;;
	--print) DRY=1 PRINT=1; shift ;;
	--no-api) NOAPI=1; shift ;;
	--owner-preseed) PRESEED=${2:?--owner-preseed needs the preseed file}; shift 2 ;;
	--release-owner) RELEASE_OWNER=1; shift ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
# shellcheck source=lib.sh
. "$D/lib.sh"
[ "$DRY" = 1 ] || owner_guard
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
if [ -n "$REF" ] || [ -n "$COMMIT" ]; then
	[ -n "$REF" ] && [ -n "$COMMIT" ] || [ -n "$BINARY" ] || die "--ref and --commit go together (the commit the ref must name)"
fi
[ -z "$BINARY" ] || [ -z "$REF" ] || die "--binary and --ref are two ways to get the daemon: give one"

BIN=/usr/local/bin/easyagw
API_BIN=/usr/local/bin/easyagw-api
PREV=$KIT_STATE/prev
CFG=/etc/easyagw/config.yaml
UNIT=easyagw.service

# --- rollback: no site file needed
if [ "$ROLLBACK" = 1 ]; then
	[ "$DRY" = 1 ] && { echo "would put $PREV/easyagw back as $BIN and restart $UNIT"; exit 0; }
	[ -x "$PREV/easyagw" ] || die "there is no previous build under $PREV (an upgrade keeps one)"
	say "rolling back to $(sed -n 's/^version=//p' "$PREV/build.info") ($(bin_commit "$PREV/easyagw"))"
	cur=$(mktemp -d)
	cp -p "$BIN" "$cur/easyagw"
	[ ! -x "$API_BIN" ] || cp -p "$API_BIN" "$cur/easyagw-api"
	{ echo "version=$(sed -n 's/^version=//p' "$KIT_STATE/current.info")"; echo "commit=$(bin_commit "$BIN")"; } >"$cur/build.info"
	install -m 0755 "$PREV/easyagw" "$BIN"
	[ ! -x "$PREV/easyagw-api" ] || install -m 0755 "$PREV/easyagw-api" "$API_BIN"
	cp -p "$PREV/build.info" "$KIT_STATE/current.info"
	rm -rf -- "$PREV"
	mv "$cur" "$PREV"
	systemctl restart "$UNIT"
	if [ -x "$API_BIN" ]; then
		# the API restarts itself: detached, so this script and the job that runs it end first
		systemd-run --on-active=3 --unit=easyagw-api-rollback systemctl restart easyagw-api.service >/dev/null 2>&1 || true
	fi
	say "rolled back; the build that was running is kept under $PREV for another rollback"
	exit 0
fi

[ -z "$PRESEED" ] || owner_preseed_install "$PRESEED"
[ -f "$SITE" ] || die "no site file $SITE (copy deploy/site.env.example there and fill it in)"
read_site "$SITE"
check_site
[ -z "$NODE_ID" ] || HA=1
[ "$HA" = 0 ] || need_set NODE_LOOPBACK

join() { local IFS=,; echo "$*"; }
# --- render everything into a staging directory first
# The access interface: the NIC, its VLAN sub-interface, or the tunnel bridge. An auth_only site without an access NIC
# gets placeholders the daemon validates (loopback, the service address as the gateway) and the access side switched off.
ACCESS_ON=true DHCP_MTU='' AUTH_ONLY_BLOCK='' TUNNEL_BLOCK='' MODPROBE_TUNNEL='' MODULES_EXTRA=''
if [ "$ACCESS_SIDE" = yes ]; then
	A=$ACCESS_IF
	[ -z "$ACCESS_VLAN" ] || A=$ACCESS_IF.$ACCESS_VLAN
else
	A=lo ACCESS_ON=false ACCESS_GATEWAY_IP=$TWAG_IP ACCESS_NETMASK=255.255.255.255 ACCESS_DNS=''
fi
[ -z "$DHCP_INTERFACE_MTU" ] || DHCP_MTU="    interface_mtu: $DHCP_INTERFACE_MTU"$'\n'
[ -z "$AUTH_ONLY_SESSION_TIMEOUT" ] || AUTH_ONLY_BLOCK="auth_only:"$'\n'"  session_timeout_seconds: $AUTH_ONLY_SESSION_TIMEOUT"$'\n\n'
b() { [ "$1" = yes ] && echo true || echo false; }
RADSEC_ENABLED_B=$(b "$RADSEC_ENABLED") RADSEC_REQUIRE_B=$(b "$RADSEC_REQUIRE_CLIENT_CERT")
if [ "$TUNNEL_ON" = yes ]; then
	TUNNEL_BLOCK="tunnel:"$'\n'"  enabled: true"$'\n'"  local_ip: $TUNNEL_LOCAL_IP"$'\n'"  allowed_source_subnets: [$(join $TUNNEL_ALLOWED_SOURCES | sed 's/,/, /g')]"$'\n'
	TUNNEL_BLOCK+="  idle_timeout_seconds: $TUNNEL_IDLE_TIMEOUT"$'\n'"  inner_vlan_id: $TUNNEL_INNER_VLAN"$'\n'"  gre_key: $TUNNEL_GRE_KEY"$'\n'"  mtu: $TUNNEL_MTU"$'\n'
	TUNNEL_BLOCK+="  manage_bridge: $(b "$TUNNEL_MANAGE_BRIDGE")"$'\n'"  port_isolation: $(b "$TUNNEL_PORT_ISOLATION")"$'\n'"  reflect_keepalive: $(b "$TUNNEL_REFLECT_KEEPALIVE")"$'\n\n'
	MODPROBE_TUNNEL="ExecStartPre=+/usr/sbin/modprobe ip_gre"$'\n'"ExecStartPre=+/usr/sbin/modprobe bridge"$'\n'
	MODULES_EXTRA=$'ip_gre\nbridge\n'
fi
# shellcheck disable=SC2086
DNS_LIST=$(join $ACCESS_DNS | sed 's/,/, /g')
# shellcheck disable=SC2086
AP_LIST=$(join $AP_SUBNETS | sed 's/,/, /g')
STA_ORIGIN='' GTP_LOCAL='' HA_NODE_LOOPBACK=''
[ "$STA_IDENTITY" = node ] || STA_ORIGIN="    origin_host: twag.$REALM"$'\n'
[ "$S2A_SOURCE" = node ] || GTP_LOCAL="  local_gtpc_ip: $TWAG_IP"$'\n'"  local_gtpu_ip: $TWAG_IP"$'\n'
[ -z "$NODE_LOOPBACK" ] || HA_NODE_LOOPBACK="  node_loopback: $NODE_LOOPBACK"$'\n'
INITIAL_ROLE=active
[ "$HA" = 0 ] || INITIAL_ROLE=standby
render() { # render <template> <out>
	local t
	t=$(cat "$1"
		echo x)
	t=${t%x}
	local k v
	for k in NODE_NAME REALM WLAN_REALM MCC MNC ACCESS_GATEWAY_IP ACCESS_NETMASK DHCP_LEASE_SEC TWAG_IP DEFAULT_APN AAA_IP AAA_PORT \
		PGW_GTPC_IP GTP_TABLE DNS_LIST AP_LIST STA_ORIGIN GTP_LOCAL HA_NODE_LOOPBACK INITIAL_ROLE ACCESS_MODE ACCESS_ON DHCP_MTU \
		AUTH_ONLY_BLOCK TUNNEL_BLOCK MODPROBE_TUNNEL HA_ACCESS_BLOCK HA_CLEANUP_LINKS HA_CLEANUP_PREFIXES RADSEC_ENABLED_B RADSEC_LISTEN RADSEC_CERT RADSEC_KEY RADSEC_CLIENT_CA RADSEC_REQUIRE_B; do
		v=${!k}
		t=${t//@$k@/$v}
	done
	t=${t//@ACCESS_IFNAME@/$A}
	t=${t//@DHCP_RENEW@/$((DHCP_LEASE_SEC / 2))}
	t=${t//@DHCP_REBIND@/$((DHCP_LEASE_SEC * 7 / 8))}
	t=${t//@RADIUS_VLAN@/${ACCESS_VLAN:-10}}
	t=${t//@PGW_GTPU_IP@/${PGW_GTPU_IP:-$PGW_GTPC_IP}}
	if grep -n '@[A-Z0-9_]*@' <<<"${t//@RADIUS_SECRET@/}" >&2; then die "unfilled value in $(basename "$1")"; fi
	t=${t//@RADIUS_SECRET@/$RADIUS_SECRET}
	mkdir -p "$(dirname "$2")"
	printf '%s' "$t" >"$2"
}
# --- the HA pair (deploy/easyagw-ha.yaml.in, ../systemd): the controller unit, its config (agw.yaml) and the active
# target are installed on every node (like EasyIMS), inert until the pairing writes node.yaml (the unit's
# ConditionPathExists gate), so a single node can be adopted without first reinstalling. Only the drop-in that binds
# the daemon to the active target, the add-wants and ha_floating stay paired-only.
HA_ACCESS_BLOCK='' HA_CLEANUP_LINKS=gtp0 HA_CLEANUP_PREFIXES=''
[ "$ACCESS_SIDE" != yes ] || HA_ACCESS_BLOCK="access:"$'\n'"  interface: $A"$'\n'"  gateway: $ACCESS_GATEWAY_IP"$'\n'
if [ "$TUNNEL_ON" = yes ]; then
	HA_CLEANUP_PREFIXES=gre-
	[ "$TUNNEL_MANAGE_BRIDGE" != yes ] || HA_CLEANUP_LINKS="gtp0, $A"
fi
UNITD=/etc/systemd/system
HA_TARGET=easyagw-ha-active.target
HA_CONTROLLER=easyagw-ha.service
HA_RENDER=easyagw-ha-render.service
HA_RENDER_TIMER=easyagw-ha-render.timer
# this name, not ha.conf: leaving or dissolving a pair removes the drop-ins by it (hanet.DropInName)
HA_DROPIN=$UNITD/$UNIT.d/20-easyagw-ha.conf
HA_CFG=/etc/easyagw/ha/agw.yaml
HA_MARKER=/run/easyagw/ha/active
# written by the pairing engine: until it is there this node is not paired, and nothing below may take the daemon or
# TWAG_IP away from it (no controller would bring them back)
PAIRED=0
[ "$HA" = 0 ] || [ ! -e "${EASYAGW_NODE_YAML:-/etc/easyagw/node.yaml}" ] || PAIRED=1
NETD=/etc/systemd/network

# ha_files: render the pair's files and add them to FILES
ha_files() {
	render "$D/easyagw-ha.yaml.in" "$ST/agw.yaml"
	cp "$ROOT/systemd/$HA_CONTROLLER" "$ROOT/systemd/easyagwha.slice" "$ROOT/systemd/$HA_TARGET" \
	   "$ROOT/systemd/$HA_RENDER" "$ROOT/systemd/$HA_RENDER_TIMER" "$ST/"
	local own='|root:easyagw'
	if [ "$DRY" = 1 ] && ! getent group easyagw >/dev/null; then own=''; fi
	FILES+=(
		"$HA_CFG|agw.yaml|0640$own"
		"$UNITD/$HA_CONTROLLER|$HA_CONTROLLER|0644"
		"$UNITD/easyagwha.slice|easyagwha.slice|0644"
		"$UNITD/$HA_RENDER|$HA_RENDER|0644"
		"$UNITD/$HA_RENDER_TIMER|$HA_RENDER_TIMER|0644"
	)
	if [ "$PAIRED" = 1 ]; then
		cp "$ROOT/systemd/$UNIT.d/ha.conf" "$ST/"
		FILES+=("$HA_DROPIN|ha.conf|0644")
	fi
	# the pairing engine writes the target unit itself: one that is there is left alone
	[ -e "$UNITD/$HA_TARGET" ] || FILES+=("$UNITD/$HA_TARGET|$HA_TARGET|0644")
}

# ha_floating [--check]: take TWAG_IP out of the persistent dummy files; on the active node the HA controller adds it
# from /run. Only that line is removed, so hand edits stay. --check only says what would be done.
ha_floating() {
	local f base new hit=0 re="^Address=${TWAG_IP//./\\.}(/32)?[[:space:]]*$"
	for f in "$NETD"/*.network; do
		if [ ! -f "$f" ] || ! grep -Eq "$re" "$f"; then continue; fi
		if [ "${1:-}" = --check ]; then echo "would remove TWAG_IP $TWAG_IP from $f"; continue; fi
		base=$PREFIX/.base$f
		new=$ST/floating.network
		grep -Ev "$re" "$f" >"$new" || true
		# a file that was as the kit wrote it stays the kit's (network.sh may rewrite it)
		if [ -e "$base" ] && cmp -s "$f" "$base"; then install -m 0644 "$new" "$base"; fi
		cat "$new" >"$f"
		echo "removed TWAG_IP $TWAG_IP from $f (the HA controller adds it on the active node)"
		hit=1
	done
	[ "$hit" = 0 ] || ! systemctl is-active -q systemd-networkd || networkctl reload
}

# ha_units: after the files and a daemon-reload. The controller is enabled, never started here (the pairing does that;
# its own unit condition keeps it off an unpaired node).
ha_units() {
	systemctl enable -q "$HA_CONTROLLER"
	[ "$PAIRED" = 1 ] || return 0
	systemctl add-wants -q "$HA_TARGET" "$UNIT"
	if changed "$HA_CFG" || changed "$UNITD/$HA_CONTROLLER"; then systemctl try-restart "$HA_CONTROLLER"; fi
}

ST=$(mktemp -d)
trap 'rm -rf -- "$ST"' EXIT
render "$D/easyagw.yaml.in" "$ST/config.yaml"
render "$D/easyagw.service.in" "$ST/easyagw.service"
printf '# The kernel modules of EasyAGW (deploy/install.sh)\ngtp\n%s' "$MODULES_EXTRA" >"$ST/modules.conf"
cat >"$ST/logrotate" <<'X'
/var/log/easyagw/*.log {
	weekly
	rotate 8
	compress
	delaycompress
	missingok
	notifempty
	copytruncate
}
X

# the live keys of an installed config survive a re-render (easyagw-api yaml-live keeps the daemon's own edits)
if [ -e "$CFG" ] && [ -x "$API_BIN" ]; then
	"$API_BIN" yaml-live merge "$ST/config.yaml" "$CFG" >"$ST/config.merged" || die "merging the live keys of $CFG failed (see above)"
	mv "$ST/config.merged" "$ST/config.yaml"
	# the daemon's live edits are no hand edit: when the installed file and the last written one differ in live keys only,
	# the installed file becomes the base (put then compares what is left)
	base=$PREFIX/.base$CFG
	if [ -e "$base" ] && cmp -s <("$API_BIN" yaml-live strip "$CFG") <("$API_BIN" yaml-live strip "$base"); then
		[ "$DRY" = 1 ] || cp -p "$CFG" "$base"
	fi
elif [ -e "$CFG" ]; then
	echo "note: $CFG exists but $API_BIN does not, so its live keys cannot be carried over; the file is treated like any other" >&2
fi

FILES=(
	"$CFG|config.yaml|0660|root:easyagw"
	"/etc/systemd/system/$UNIT|easyagw.service|0644"
	"/etc/modules-load.d/easyagw.conf|modules.conf|0644"
	"/etc/logrotate.d/easyagw|logrotate|0644"
)
# a not-yet-existing user: put cannot chown to it in a dry run
if [ "$DRY" = 1 ] && ! getent group easyagw >/dev/null; then FILES[0]="$CFG|config.yaml|0660"; fi
ha_files

if [ "$DRY" = 1 ]; then
	if [ "$PRINT" = 1 ]; then print_files; exit 0; fi
	say "dry run: $NODE_NAME, access $A (mode $ACCESS_MODE, tunnel $TUNNEL_ON), HA=$HA, initial role $INITIAL_ROLE"
	report_files
	[ "$PAIRED" = 0 ] || ha_floating --check
	exit 0
fi

# --- preflight: the kernel module, and the kernel
kmajor=$(uname -r | cut -d. -f1)
[ "$kmajor" -ge 5 ] || die "the kernel is $(uname -r): the gtp module needs 5.x or newer"
apt_need modprobe:kmod ip:iproute2 curl:curl openssl:openssl
if ! modinfo gtp >/dev/null 2>&1 && [ ! -d /sys/module/gtp ]; then
	die "the kernel module gtp is not available for $(uname -r) (Ubuntu: linux-modules-extra-$(uname -r))"
fi
# A module already in the kernel satisfies the requirement: modprobe is refused when install.sh
# runs as a child of a service with ProtectKernelModules=yes (the config-apply path through
# easyagw-api), and that is harmless once the daemon's own +modprobe (or /etc/modules-load.d) has
# loaded it. Only a module that is neither loadable nor loaded is a real failure.
modprobe gtp || [ -d /sys/module/gtp ] || die "modprobe gtp failed (and gtp is not already loaded)"
say "kernel $(uname -r): gtp module loaded"
if [ "$TUNNEL_ON" = yes ]; then
	{ modprobe ip_gre || [ -d /sys/module/ip_gre ]; } && { modprobe bridge || [ -d /sys/module/bridge ]; } \
		|| die "the tunnel terminator needs the ip_gre and bridge kernel modules (Ubuntu: linux-modules-extra-$(uname -r))"
	say "ip_gre and bridge modules loaded"
fi

# --- the build: from this checkout at a pinned commit, or the binaries given
NEWBIN=0 VERSION='' GOT='' APIARG=()
if [ "$CONFIGONLY" = 1 ]; then
	[ -x "$BIN" ] || die "--config-only: $BIN is not installed (run install.sh without it first)"
	GOT=$(bin_commit "$BIN")
	VERSION=$(sed -n 's/^version=//p' "$KIT_STATE/current.info" 2>/dev/null || true)
	"$BIN" -validate -c "$ST/config.yaml" >/dev/null || { "$BIN" -validate -c "$ST/config.yaml" >&2 || true; die "the rendered config does not validate with $BIN (see above)"; }
else
	install -d -m 0755 "$KIT_STATE" "$KIT_STATE/builds"
	if [ -n "$BINARY" ]; then
		[ -f "$BINARY" ] || die "--binary: no such file $BINARY"
		have=$(bin_commit "$BINARY")
		[ -n "$have" ] || die "--binary: $BINARY says no commit (easyagw -version)"
		[ -z "$COMMIT" ] || [[ ${COMMIT:0:${#have}} == "$have" ]] || die "--binary says commit $have, not the expected $COMMIT: refusing"
		NEW=$KIT_STATE/builds/$have
		rm -rf -- "$NEW.tmp"
		install -d "$NEW.tmp"
		install -m 0755 "$BINARY" "$NEW.tmp/easyagw"
		[ -z "$APIBINARY" ] || install -m 0755 "$APIBINARY" "$NEW.tmp/easyagw-api"
		VERSION=$("$BINARY" -version | sed -n '1s/^EasyAGW //p')
		rm -rf -- "$NEW"
		mv "$NEW.tmp" "$NEW"
	else
		apt_need go:golang-go git:git make:make node:nodejs npm:npm
		if [ -n "$REF" ]; then
			git_ rev-parse --verify --quiet "$REF^{commit}" >/dev/null || git_ fetch --quiet --tags origin "$REF" || true
			FULL=$(resolve_pin "$REF" "$COMMIT")
			VERSION=${LABEL:-$REF}
		else
			[ -z "$(git_ status --porcelain --untracked-files=no)" ] || die "the checkout has local changes: commit them, or pin a ref with --ref and --commit"
			FULL=$(git_ rev-parse HEAD)
			VERSION=$(git_ describe --tags --always 2>/dev/null || echo "${FULL:0:12}")
		fi
		NEW=$KIT_STATE/builds/${FULL:0:12}
		if [ -x "$NEW/easyagw" ] && [ -x "$NEW/easyagw-api" ] && [ "$(bin_commit "$NEW/easyagw")" = "${FULL:0:12}" ]; then
			echo "build ${FULL:0:12} present"
		else
			rm -rf -- "$NEW.tmp"
			build_source "$FULL" "$VERSION" "$NEW.tmp"
			rm -rf -- "$NEW"
			mv "$NEW.tmp" "$NEW"
		fi
	fi
	GOT=$(bin_commit "$NEW/easyagw")
	[ -n "$GOT" ] || die "the built daemon says no commit"
	[ -z "${FULL:-}" ] || [ "$GOT" = "${FULL:0:12}" ] || die "the built daemon says commit $GOT, not ${FULL:0:12}: refusing"
	# the new config must validate with the new daemon before anything is installed
	"$NEW/easyagw" -validate -c "$ST/config.yaml" >/dev/null || { "$NEW/easyagw" -validate -c "$ST/config.yaml" >&2 || true; die "the rendered config does not validate with $NEW/easyagw (see above)"; }
	# keep the build that runs now, for a rollback (once per different build)
	if [ -x "$BIN" ] && [ "$(bin_commit "$BIN")" != "$GOT" ]; then
		rm -rf -- "$PREV"
		install -d "$PREV"
		cp -p "$BIN" "$PREV/easyagw"
		[ ! -x "$API_BIN" ] || cp -p "$API_BIN" "$PREV/easyagw-api"
		{ echo "version=$(sed -n 's/^version=//p' "$KIT_STATE/current.info" 2>/dev/null || true)"; echo "commit=$(bin_commit "$BIN")"; } >"$PREV/build.info"
		say "kept the previous build ($(bin_commit "$BIN")) under $PREV for a rollback"
	fi
	if ! cmp -s "$NEW/easyagw" "$BIN"; then
		install -m 0755 "$NEW/easyagw" "$BIN.new"
		mv -f "$BIN.new" "$BIN"
		NEWBIN=1
		echo "wrote $BIN ($VERSION, $GOT)"
	fi
	{ echo "version=$VERSION"; echo "commit=$GOT"; echo "installed=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; } >"$KIT_STATE/current.info"
	[ ! -x "$NEW/easyagw-api" ] || APIARG=(--binary "$NEW/easyagw-api")
fi

# --- the user, the directories, the admin token
getent group easyagw >/dev/null || groupadd --system easyagw
id easyagw >/dev/null 2>&1 || useradd --system --gid easyagw --home-dir /var/lib/easyagw --shell /usr/sbin/nologin --comment "EasyAGW daemon" easyagw
install -d -m 0770 -o root -g easyagw /etc/easyagw
# The site file's own directory is root-only, unless it is /etc/easyagw itself (the default --site): that one stays
# group-writable for the daemon, which writes config.yaml through its config API (a temporary file, then a rename,
# with config.yaml.bak beside it). site.env itself is 0600 root.
[ "$(dirname "$SITE")" = /etc/easyagw ] || install -d -m 0700 -o root -g root "$(dirname "$SITE")"
install -d -m 0750 -o easyagw -g easyagw /var/lib/easyagw /var/log/easyagw
if [ ! -s /etc/easyagw/admin.token ]; then
	umask 077
	openssl rand -hex 32 >/etc/easyagw/admin.token
	umask 022
	echo "made the admin token /etc/easyagw/admin.token"
fi
chown root:easyagw /etc/easyagw/admin.token
chmod 0640 /etc/easyagw/admin.token

# --- RadSec: the directory the management API writes the certificates to (group easyagw reads it). With RadSec on, the
# files must exist before the daemon starts. A missing server certificate and key are made self-signed (replace them with
# POST /api/v1/radsec/stage and /activate); the client CA that signed the APs' certificates cannot be made up.
install -d -m 0750 -o root -g easyagw /etc/easyagw/radsec
if [ "$RADSEC_ENABLED" = yes ]; then
	if [ ! -s "$RADSEC_CERT" ] && [ ! -s "$RADSEC_KEY" ]; then
		umask 077
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=easyagw-radsec" \
			-addext "subjectAltName=IP:$TWAG_IP" -keyout "$RADSEC_KEY" -out "$RADSEC_CERT" 2>/dev/null
		umask 022
		chown root:easyagw "$RADSEC_KEY" "$RADSEC_CERT"
		chmod 0640 "$RADSEC_KEY" "$RADSEC_CERT"
		echo "made the self-signed RadSec server certificate $RADSEC_CERT (SAN IP $TWAG_IP)"
	fi
	[ -s "$RADSEC_CERT" ] && [ -s "$RADSEC_KEY" ] || die "RADSEC_ENABLED=yes: $RADSEC_CERT and $RADSEC_KEY must both exist"
	if [ "$RADSEC_REQUIRE_CLIENT_CERT" = yes ] && [ ! -s "$RADSEC_CLIENT_CA" ]; then
		die "RADSEC_ENABLED=yes needs the CA that signed the APs' certificates in $RADSEC_CLIENT_CA (POST /api/v1/radsec/stage with client_ca, then /activate), or RADSEC_REQUIRE_CLIENT_CERT=no (lab only)"
	fi
fi

# --- the host network (deploy/network.sh): a plain install makes the transit link, the service /32s and OSPF itself. Not run
# for --config-only or --no-api (the management API runs network.sh as its own step, and an upgrade changes no network).
if [ "$NOAPI" = 0 ] && [ -z "${EASYCORE_MANAGED_BY:-}" ]; then
	NETARGS=(--site "$SITE")
	[ "$HA" = 0 ] || NETARGS+=(--ha)
	"$D/network.sh" "${NETARGS[@]}"
fi

# --- the files
install -d -m 0750 -o root -g easyagw "$(dirname "$HA_CFG")"
put_all
[ "$PAIRED" = 0 ] || ha_floating
systemctl daemon-reload
systemctl enable -q "$UNIT"
ha_units
# A node that is HA but not the active (no controller marker) keeps its daemon stopped: a paired standby (the drop-in's
# condition gates it), or an --ha node not yet paired (it must not start active and seize the floating TWAG_IP that the
# pair's active holds; it stays stopped until the pairing makes it a standby, then the controller runs it on takeover).
STANDBY=0
[ "$HA" = 0 ] || [ -e "$HA_MARKER" ] || STANDBY=1
if systemctl is-active -q "$UNIT"; then
	RESTART=0
	if [ "$HA" = 0 ]; then
		[ "$CHANGED" = 0 ] || RESTART=1
	else
		# the controller's own files are no reason to restart the daemon
		for f in "$CFG" "$UNITD/$UNIT" "$HA_DROPIN" /etc/modules-load.d/easyagw.conf; do
			! changed "$f" || RESTART=1
		done
	fi
	if [ "$RESTART" = 1 ] || [ "$NEWBIN" = 1 ]; then
		say "restarting the daemon"
		systemctl restart "$UNIT"
	fi
elif [ "$STANDBY" = 0 ]; then
	say "starting the daemon (role: $INITIAL_ROLE)"
	systemctl start "$UNIT"
fi

# --- the management API (deploy/api.sh): the door EasyManager owns this host through. It is not touched when
# EasyManager itself runs this script: an upgrade job installs it last, detached (it restarts itself).
if [ "$NOAPI" = 0 ] && [ -z "${EASYCORE_MANAGED_BY:-}" ]; then
	if [ -z "$MGMT_IP" ]; then
		echo "note: MGMT_IP is not set in $SITE, so the management API is not installed; run deploy/api.sh install --listen IP when you want it" >&2
	else
		"$D/api.sh" --site "$SITE" install "${APIARG[@]}" || echo "note: the management API did not install; run deploy/api.sh install" >&2
	fi
fi

if [ "$STANDBY" = 1 ]; then
	say "pair node, not active: the daemon stays stopped until the HA controller makes this node active ($VERSION, commit $GOT; $CHANGED files written, $KEPT kept)"
	exit 0
fi

TOKEN=$(head -n 1 /etc/easyagw/admin.token)
for _ in $(seq 1 30); do
	if curl -fsS -m 2 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8085/api/v1/status" >/dev/null 2>&1; then
		say "the daemon's admin API answers on 127.0.0.1:8085 ($VERSION, commit $GOT, role $INITIAL_ROLE; $CHANGED files written, $KEPT kept)"
		[ "$PAIRED" = 0 ] || echo "Pair node, active: the HA controller writes /run/easyagw/role and adds TWAG_IP."
		exit 0
	fi
	sleep 2
done
echo "the new binaries are installed, but the gateway daemon does not answer on 127.0.0.1:8085 (role $INITIAL_ROLE): journalctl -u $UNIT -n 50" >&2
# Exit 3, not 1: the build and the install finished (the binaries are in place), only the data-plane daemon did not come
# up. A caller that upgrades the management API separately (the node upgrade) must still replace it, so the node stays
# manageable and can be fixed or paired (a common cause here is a single node whose config binds the pair's floating
# address, which only the active node holds: pairing makes this node a standby, whose daemon is stopped).
exit 3
