#!/bin/bash
# Runs as root inside the disposable test container. Never run this on a real host.
set -eu

AIO=/opt/aio-ops-test/bin/aio-ops
SOCK=/run/aio-ops/agent.sock

ok() { echo "ok - $1"; }
fail() { echo "FAIL - $1" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || fail "refusing to run outside a container"

getent group aio-ops >/dev/null || groupadd --system aio-ops
id aio-ops >/dev/null 2>&1 || useradd --system -g aio-ops --no-create-home --shell /usr/sbin/nologin aio-ops
id intruder >/dev/null 2>&1 || useradd --no-create-home --shell /bin/sh intruder
usermod -aG aio-ops intruder
id -nG intruder | tr ' ' '\n' | grep -qx aio-ops || fail "intruder is in group aio-ops"
ok "users aio-ops and intruder (member of group aio-ops) exist"

mkdir -p /run/aio-ops
"$AIO" agent >/tmp/agent.log 2>&1 &
AGENT_PID=$!
trap 'kill "$AGENT_PID" 2>/dev/null || true' EXIT

i=0
while [ ! -S "$SOCK" ]; do
	i=$((i + 1))
	[ "$i" -le 100 ] || { cat /tmp/agent.log >&2; fail "agent socket appeared"; }
	sleep 0.1
done

[ "$(stat -c '%a %U %G' "$SOCK")" = "660 root aio-ops" ] || fail "socket is 660 root aio-ops, got $(stat -c '%a %U %G' "$SOCK")"
ok "socket is 660 root:aio-ops"

out=$(su -s /bin/sh aio-ops -c "$AIO agent-call host-info") || fail "aio-ops user can call host-info"
case "$out" in *'"hostname"'*) ok "aio-ops user gets host-info with hostname" ;; *) fail "host-info output has hostname: $out" ;; esac

if su -s /bin/sh intruder -c "$AIO agent-call ping" >/dev/null 2>&1; then
	fail "intruder (group member, wrong uid) is rejected"
fi
sleep 0.3
grep -q "dropping connection from disallowed uid" /tmp/agent.log || { cat /tmp/agent.log >&2; fail "agent logged the disallowed-uid drop"; }
ok "intruder is rejected despite group membership (agent logged the drop)"

"$AIO" agent-call ping >/dev/null || fail "root can ping"
ok "root can ping"
