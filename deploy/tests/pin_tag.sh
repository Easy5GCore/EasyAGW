#!/usr/bin/env bash
# resolve_pin: a ref is built only when it names the commit the caller expects. A moved tag is refused.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"
# shellcheck source=../lib.sh
. "$D/lib.sh"
ROOT=$T/repo
git init -q "$ROOT"
git_c() { git -C "$ROOT" -c user.name=t -c user.email=t@example.invalid "$@"; }
echo 1 >"$ROOT/f"
git_c add f
git_c commit -q -m one
c1=$(git_c rev-parse HEAD)
git_c tag v1.0.0
echo 2 >"$ROOT/f"
git_c commit -q -am two
c2=$(git_c rev-parse HEAD)
ok() { [ "$(resolve_pin "$1" "$2")" = "$3" ] || fail "resolve_pin $1 $2"; }
ok v1.0.0 "$c1" "$c1"
ok "$c2" "$c2" "$c2"
no() { # no WHAT REF COMMIT: must die (in a subshell: die exits)
	if (resolve_pin "$2" "$3") >/dev/null 2>&1; then fail "$1 was accepted"; fi
}
no "a tag that names another commit" v1.0.0 "$c2"
git_c tag -f v1.0.0 "$c2" >/dev/null 2>&1
no "a moved tag" v1.0.0 "$c1"
no "a short commit" v1.0.0 "${c1:0:12}"
no "an unknown ref" v9.9.9 "$c1"
no "a ref with .." "v1.0.0..main" "$c1"
no "a ref that starts with a dash" "--upload-pack=x" "$c1"
echo ok
