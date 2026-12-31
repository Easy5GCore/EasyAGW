# shellcheck shell=bash
# Sourced by the kit tests: a throw-away site file from site.env.example, and the render helpers. No root, no host changes.
D=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
# site [LINE|-KEY]...: writes $T/site.env (the example; -KEY removes a key, any other argument is appended and wins)
site() {
	local a
	cp "$D/site.env.example" "$T/site.env"
	for a in "$@"; do
		case $a in
		-*) sed -i "/^${a#-}=/d" "$T/site.env" ;;
		*) printf '%s\n' "$a" >>"$T/site.env" ;;
		esac
	done
}
net() { EASYCORE_MANAGED_BY=easymanager "$D/network.sh" --site "$T/site.env" --print "$@" 2>&1 || true; }
inst() { EASYCORE_MANAGED_BY=easymanager "$D/install.sh" --site "$T/site.env" --print "$@" 2>&1 || true; }
# file_of NAME < printed output: the body of one printed file
file_of() { awk -v f="### $1" '$0==f{p=1;next} /^### /{p=0} p'; }
# refuse CMD WHAT LINE...: the render must fail (no "###" file header in the output)
refuse() {
	local cmd=$1 what=$2
	shift 2
	local out
	site "$@"
	out=$("$cmd")
	if grep -q '^###' <<<"$out"; then fail "$what was accepted"; fi
}
