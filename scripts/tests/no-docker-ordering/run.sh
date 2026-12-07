#!/usr/bin/env bash
# Self-test for deploy/test/no-docker-ordering.sh against fixture unit trees,
# and against the real deploy/systemd tree.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../../../deploy/test/no-docker-ordering.sh"
fails=0

if "$script" >/dev/null 2>&1; then echo "ok - real tree passes"; else echo "FAIL - real tree should pass" >&2; fails=$((fails + 1)); fi
if "$script" "$here/ok" >/dev/null 2>&1; then echo "ok - fixture ok passes (comments are ignored)"; else echo "FAIL - fixture ok should pass" >&2; fails=$((fails + 1)); fi
for f in bad bad-base bad-continuation bad-requisite bad-upholds bad-spacing; do
	if out=$("$script" "$here/$f" 2>&1); then echo "FAIL - fixture $f should fail" >&2; fails=$((fails + 1))
	else
		rc=$?
		if [ "$rc" -eq 1 ] && grep -q 'docker\|containerd' <<<"$out"; then echo "ok - fixture $f fails"; else echo "FAIL - fixture $f exit $rc: $out" >&2; fails=$((fails + 1)); fi
	fi
done
if "$script" "$here/ok-continuation" >/dev/null 2>&1; then echo "ok - fixture ok-continuation passes"; else echo "FAIL - fixture ok-continuation should pass" >&2; fails=$((fails + 1)); fi
[ "$fails" -eq 0 ] || exit 1
