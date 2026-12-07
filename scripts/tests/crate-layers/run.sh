#!/usr/bin/env bash
# Self-test for scripts/check-crate-layers.sh against fixture `cargo metadata`
# documents. Run from anywhere.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../../check-crate-layers.sh"
fails=0

expect_ok() { # fixture
	if out=$("$script" "$here/$1" 2>&1); then echo "ok - $1 passes"; else
		echo "FAIL - $1 should pass: $out" >&2; fails=$((fails + 1)); fi
}
expect_bad() { # fixture edge-text
	if out=$("$script" "$here/$1" 2>&1); then
		echo "FAIL - $1 should fail" >&2; fails=$((fails + 1))
	else
		rc=$?
		if [ "$rc" -ne 1 ]; then echo "FAIL - $1 exit $rc, want 1" >&2; fails=$((fails + 1))
		elif ! grep -qF -- "$2" <<<"$out"; then echo "FAIL - $1 output lacks '$2': $out" >&2; fails=$((fails + 1))
		else echo "ok - $1 fails naming '$2'"; fi
	fi
}

expect_ok ok.json
expect_ok ok-access-auth.json
expect_ok ok-testsupport-dev.json
expect_bad bad-interface-to-impl.json "aio-ops-secrets -> aio-ops-metrics"
expect_bad bad-interface-to-server.json "aio-ops-hub -> aio-ops-server"
expect_bad bad-cross-lane.json "aio-ops-deploy -> aio-ops-metrics"
expect_bad bad-access-to-lane.json "aio-ops-access -> aio-ops-metrics"
# The interface crate of a lane is still an interface crate: lane metadata on
# an `-api` crate does not let it depend on its own implementation crate.
expect_bad bad-access-api-to-access.json "aio-ops-access-api -> aio-ops-access"
expect_bad bad-agent-direct.json "aio-ops-agent -> aio-ops-db"
expect_bad bad-agent-transitive.json "aio-ops-agent -> aio-ops-auth"

expect_bad bad-unclassified.json "aio-ops-mystery"
# Lane values are a closed set (contracts §g.3 plus the access lane).
expect_bad bad-unknown-lane.json "aio-ops-deploy has unknown lane \"deploy\""
expect_bad bad-interface-to-agent.json "aio-ops-hub -> aio-ops-agent"
expect_bad bad-interface-to-webembed.json "aio-ops-hub -> aio-ops-web-embed"
expect_bad bad-interface-to-testsupport.json "aio-ops-hub -> aio-ops-test-support"
expect_bad bad-testsupport-in-release.json "rule 5 (aio-ops-test-support is in the release graph of aio-ops)"
expect_bad bad-empty.json "no workspace packages"

# A relative fixture path works from any directory (the script must resolve it
# before it changes directory).
if (cd "$here" && "$script" ok.json >/dev/null 2>&1); then echo "ok - relative fixture path"; else echo "FAIL - relative fixture path" >&2; fails=$((fails + 1)); fi

[ "$fails" -eq 0 ] || exit 1
