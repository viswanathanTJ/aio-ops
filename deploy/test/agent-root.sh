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
FAKE_PID=
trap 'kill "$AGENT_PID" $FAKE_PID 2>/dev/null || true; pkill -u aio-ops -f "aio-ops server" 2>/dev/null || true' EXIT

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

# --- The web server as the aio-ops user, and the break-glass CLI as root. ---

DATA=/var/lib/aio-ops
install -d -o aio-ops -g aio-ops -m 700 "$DATA"

# Polls /api/health until its body contains $1, for at most 30 s. The server
# refreshes the agent status on a 5 s keepalive, so allow several ticks.
health_has() {
	i=0
	while ! curl -fsS http://localhost:8484/api/health 2>/dev/null | grep -q "$1"; do
		i=$((i + 1))
		[ "$i" -le 300 ] || return 1
		sleep 0.1
	done
}

# The break-glass CLI runs first, so it (not the server) creates the database
# and key; the ownership check below is then about what the root CLI wrote.
# As root it drops to aio-ops with no supplementary groups (F8).
AIO_OPS_DATA_DIR=$DATA RUST_LOG=aio_ops_cli=debug "$AIO" allowlist list >/tmp/cli.out 2>/tmp/cli.err \
	|| { cat /tmp/cli.err >&2; fail "root can run allowlist list"; }
grep -Eq 'groups=(Ok\()?\[\]' /tmp/cli.err || { cat /tmp/cli.err >&2; fail "drop_privileges logged groups=[]"; }
ok "root allowlist list exits 0 and drops all supplementary groups (groups=[])"

# Every data file is aio-ops:aio-ops: a root CLI that failed to drop
# privileges would leave root-owned files the server cannot open. $1 names
# the step just run. -wal/-shm are checked when present (a clean close may
# remove them).
owned_by_aio_ops() {
	for f in "$DATA"/aio-ops.db "$DATA"/aio-ops.db-wal "$DATA"/aio-ops.db-shm "$DATA"/local.key; do
		[ -e "$f" ] || continue
		[ "$(stat -c '%U:%G' "$f")" = "aio-ops:aio-ops" ] || fail "after $1: $f is aio-ops:aio-ops, got $(stat -c '%U:%G' "$f")"
	done
	[ -e "$DATA/aio-ops.db" ] && [ -e "$DATA/local.key" ] || fail "after $1: database and key exist"
	ok "after $1: database, wal/shm and local.key are aio-ops:aio-ops"
}
owned_by_aio_ops "allowlist list"

su -s /bin/sh aio-ops -c "AIO_OPS_DATA_DIR=$DATA exec $AIO server" >/tmp/server.log 2>&1 &
health_has '"agent":"up"' || { cat /tmp/server.log >&2; fail "server reports the real agent up"; }
ok "server (as aio-ops) reports agent up"

# A second agent speaking another protocol version: the server must say so.
kill "$AGENT_PID"
wait "$AGENT_PID" 2>/dev/null || true
rm -f "$SOCK"
python3 /opt/aio-ops-test/deploy/test/fake-agent.py "$SOCK" &
FAKE_PID=$!
health_has '"agent":"mismatch"' || { cat /tmp/server.log >&2; fail "server reports agent protocol mismatch"; }
ok "server reports agent mismatch for a fake agent speaking protocol 99"

kill "$FAKE_PID"
wait "$FAKE_PID" 2>/dev/null || true
FAKE_PID=
pkill -u aio-ops -f "aio-ops server"
i=0
while pgrep -u aio-ops -f "aio-ops server" >/dev/null; do
	i=$((i + 1))
	[ "$i" -le 100 ] || fail "server stopped"
	sleep 0.1
done

# Added only now: an entry would make the server refuse the localhost health probe.
AIO_OPS_DATA_DIR=$DATA "$AIO" allowlist add 203.0.113.7 >/dev/null || fail "root can run allowlist add"
AIO_OPS_DATA_DIR=$DATA "$AIO" allowlist list | grep -q '^203\.0\.113\.7/32' || fail "allowlist list shows the entry"
ok "allowlist list shows the entry"
owned_by_aio_ops "allowlist add (after a server run)"

set +e
out=$(AIO_OPS_DATA_DIR=$DATA "$AIO" user reset-passkeys nobody 2>&1)
rc=$?
set -e
[ "$rc" -eq 1 ] || fail "reset-passkeys for an unknown user exits 1, got $rc"
[ "$out" = "No user named nobody." ] || fail "reset-passkeys says who is missing: $out"
ok "reset-passkeys for an unknown user exits 1 with No user named nobody."
owned_by_aio_ops "reset-passkeys"
