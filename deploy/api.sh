#!/usr/bin/env bash
# The management API of this gateway host (easyagw-api): the one door EasyManager uses to own the gateway. It is installed
# as a systemd service and answers on HTTPS (default port 8443) on the management address only, with a self-signed
# certificate made here. It does nothing for anyone but the node's owner: claim it with an owner code (see README,
# "Management API"). Modelled on Easy5GCore/EasyCore-ePDG deploy/api.sh.
#
#   sudo deploy/api.sh install [--listen IP[:PORT]] [--binary FILE] [--new-cert] [--new-key] [--dry-run]
#   sudo deploy/api.sh status
#
#   --listen A  the address (and port) it listens on; default: MGMT_IP of the site file, port 8443
#   --binary F  install this binary instead of the one built from this checkout (a release bundle: no toolchain)
#   --new-cert  sign the certificate again with the SAME key (a new serial and dates: the owner's pin on the key holds)
#   --new-key   make a new key as well (the key changes: an owner must pin it again; the API's POST /api/v1/tls/stage
#               and /tls/activate do this without a root shell and without losing the owner)
#   --dry-run   show what would be done
#
# Owner code (run on the node, as root):  easyagw-api owner-code
# Who owns it:                            easyagw-api owner-show
# Take it back:                           easyagw-api owner-release
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/easyagw-kit/site.env
DRY=0 NEWCERT=0 NEWKEY=0 CMD='' LISTEN='' BINARY=''
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--listen) LISTEN=${2:?--listen needs an address}; shift 2 ;;
	--binary) BINARY=${2:?--binary needs a file}; shift 2 ;;
	--new-cert) NEWCERT=1; shift ;;
	--new-key) NEWCERT=1 NEWKEY=1; shift ;;
	--dry-run) DRY=1; shift ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	install | status) [ -z "$CMD" ] || { echo "one command only" >&2; exit 2; }; CMD=$1; shift ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
[ -n "$CMD" ] || { sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 2; }
# shellcheck source=lib.sh
. "$D/lib.sh"

BIN=/usr/local/bin/easyagw-api
ETC=$EASYAGW_API_ETC
UNIT=easyagw-api.service

cmd_status() {
	printf '  %-24s %s/%s\n' "$UNIT" "$(systemctl is-enabled "$UNIT" 2>/dev/null || true)" "$(systemctl is-active "$UNIT" 2>/dev/null || true)"
	if [ -x "$BIN" ]; then
		echo "  binary: $BIN ($("$BIN" version))"
		echo "  certificate fingerprint: $("$BIN" fingerprint 2>/dev/null || echo none)"
		echo "  owner: $("$BIN" owner-show 2>/dev/null || true)"
	else
		echo "  binary: missing ($BIN)"
	fi
	if [ -f "$ETC/api.env" ]; then sed 's/^/  api.env: /' "$ETC/api.env"; fi
}

cmd_install() {
	[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
	if [ -z "$LISTEN" ]; then
		[ -f "$SITE" ] || die "no site file $SITE and no --listen"
		read_site "$SITE"
		[ -n "$MGMT_IP" ] || die "MGMT_IP is not set in $SITE: give --listen IP[:PORT] (the management address)"
		LISTEN=$MGMT_IP
	fi
	case $LISTEN in *:*) ;; *) LISTEN=$LISTEN:8443 ;; esac
	local ip=${LISTEN%:*} rev out
	ipv4 "$ip" || die "the listen address is not an IPv4 address: $ip"
	[ "$ip" != 0.0.0.0 ] || die "listen on the management address, not 0.0.0.0"
	rev=$(git_ rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
	if [ "$DRY" = 1 ]; then
		say "dry run: would install easyagw-api $rev as $BIN, $ETC/api.env (listen $LISTEN, kit $ROOT),"
		echo "the certificate in $ETC/tls (if missing) and $UNIT; enable and start it."
		return 0
	fi
	apt_need openssl:openssl prometheus-node-exporter:prometheus-node-exporter
	install -d -m 0755 "$KIT_STATE"
	if [ -z "$BINARY" ]; then
		apt_need go:golang-go git:git make:make node:nodejs npm:npm
		out=$KIT_STATE/builds/api-$rev
		if [ ! -x "$out/easyagw-api" ]; then
			rm -rf -- "$out.tmp"
			build_source "$(git_ rev-parse HEAD)" "$(git_ describe --tags --always 2>/dev/null || echo "$rev")" "$out.tmp"
			rm -rf -- "$out"
			mv "$out.tmp" "$out"
		fi
		BINARY=$out/easyagw-api
	fi
	[ -f "$BINARY" ] || die "--binary: no such file $BINARY"
	NEWBIN=0
	if ! cmp -s "$BINARY" "$BIN"; then
		install -m 0755 "$BINARY" "$BIN.new"
		mv -f "$BIN.new" "$BIN"
		echo "wrote $BIN ($("$BIN" version))"
		NEWBIN=1
	fi
	install -d -m 0700 "$ETC" "$ETC/tls"
	if [ "$NEWCERT" = 1 ] || [ ! -s "$ETC/tls/api.crt" ] || [ ! -s "$ETC/tls/api.key" ]; then
		umask 077
		san="subjectAltName=IP:$ip,DNS:$(hostname -f 2>/dev/null || hostname)"
		if [ "$NEWKEY" != 1 ] && [ -s "$ETC/tls/api.key" ] && openssl pkey -in "$ETC/tls/api.key" -noout 2>/dev/null; then
			# The key stays: a renewed certificate is signed with it, so a pin on the key (SPKI) holds.
			openssl req -x509 -new -key "$ETC/tls/api.key" -days 3650 -subj "/CN=easyagw-api" -addext "$san" -out "$ETC/tls/api.crt.new" 2>/dev/null
			mv -f "$ETC/tls/api.crt.new" "$ETC/tls/api.crt"
			echo "signed the certificate $ETC/tls/api.crt again with the same key"
		else
			openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=easyagw-api" \
				-addext "$san" -keyout "$ETC/tls/api.key" -out "$ETC/tls/api.crt" 2>/dev/null
			chmod 600 "$ETC/tls/api.key"
			echo "made the certificate $ETC/tls/api.crt with a new key"
		fi
		NEWBIN=1
	fi
	ST=$(mktemp -d)
	trap 'rm -rf -- "$ST"' EXIT
	printf '# Written by deploy/api.sh. EASYAGW_KIT is the checkout whose deploy/*.sh the API runs.\nEASYAGW_API_LISTEN=%s\nEASYAGW_KIT=%s\n' "$LISTEN" "$ROOT" >"$ST/api.env"
	cp "$D/easyagw-api.service.in" "$ST/$UNIT"
	FILES=("$ETC/api.env|api.env|0600" "/etc/systemd/system/$UNIT|$UNIT|0644")
	put_all
	systemctl daemon-reload
	systemctl enable -q "$UNIT"
	if [ "$NEWBIN" = 1 ] || [ "$CHANGED" -gt 0 ] || ! systemctl is-active -q "$UNIT"; then
		systemctl restart "$UNIT"
	fi
	say "the management API listens on https://$LISTEN"
	echo "certificate fingerprint (SHA-256): $("$BIN" fingerprint)"
	OWNER=$("$BIN" owner-show)
	echo "owner: $OWNER"
	# The claim hint is for a node nobody owns yet; an owned node already has its manager.
	if [ "$OWNER" = "not owned" ]; then
		echo "Claim it from EasyManager: run 'easyagw-api owner-code' here as root and paste the code (one use, 1 hour)."
	fi
}

case $CMD in
install) cmd_install ;;
status) cmd_status ;;
esac
