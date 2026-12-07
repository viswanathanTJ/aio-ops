#!/bin/sh
# Self-test for scripts/check-motion.sh against the fixture trees in ./fixtures.
# Each fixture is a mini repo root (web/src/...). Run from anywhere.
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../../check-motion.sh"
fails=0

expect_ok() { # fixture [allowlist]
	if out=$(sh "$script" "$here/fixtures/$1" "${2:-/dev/null}" 2>&1); then echo "ok - $1 passes"
	else echo "FAIL - $1 should pass: $out"; fails=$((fails + 1)); fi
}
expect_bad() { # fixture expected-text
	out=$(sh "$script" "$here/fixtures/$1" /dev/null 2>&1); rc=$?
	if [ "$rc" -ne 1 ]; then echo "FAIL - $1 exit $rc, want 1"; fails=$((fails + 1))
	elif ! printf '%s' "$out" | grep -qF -- "$2"; then echo "FAIL - $1 output lacks '$2': $out"; fails=$((fails + 1))
	else echo "ok - $1 fails with '$2'"; fi
}

expect_bad bad-transition 'a.css:3:'
expect_bad bad-transition '`background`'
expect_bad bad-all '`all`'
expect_bad bad-property '`color`'
expect_bad bad-keyframes '`width`'
expect_bad bad-svelte 'A.svelte:4:'
expect_ok ok-motion
expect_ok ok-allowlist "$here/fixtures/ok-allowlist/allowlist.txt"
expect_bad ok-allowlist 'grid-template-rows'   # same tree without the allowlist must fail

[ "$fails" -eq 0 ] && echo "all m0d-motion checks passed" || { echo "$fails failure(s)"; exit 1; }
