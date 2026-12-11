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

# --- Observe.DiskUsage round trip (M1). agent-call has no disk-usage op, so a
# small client speaks the framing itself: 4-byte big-endian length + JSON.
# python3-minimal has no json module; the reply is checked with regexes. ---
PROTO=$("$AIO" agent-call version | sed -n 's/.*"protocol":\([0-9]*\).*/\1/p')
[ -n "$PROTO" ] || fail "agent-call version reports a protocol"
out=$(python3 - "$SOCK" "$PROTO" <<'EOF'
import re
import socket
import struct
import sys

path, proto = sys.argv[1], int(sys.argv[2])


def read_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            sys.exit("agent closed the connection")
        buf += chunk
    return buf


def send(s, body):
    s.sendall(struct.pack(">I", len(body)) + body)


def recv(s):
    (n,) = struct.unpack(">I", read_exact(s, 4))
    return read_exact(s, n).decode()


s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(path)
send(s, ('{"protocol":%d,"version":"test"}' % proto).encode())
hello = recv(s)
if '"protocol":%d' % proto not in hello:
    sys.exit("agent hello: " + hello)
send(s, b'{"id":1,"op":{"type":"Observe","op":"DiskUsage"}}')
reply = recv(s)
print(reply)
if not reply.startswith('{"id":1,"outcome":{"status":"ok","body":{"type":"Observe","result":"DiskUsage","mounts":['):
    sys.exit("not a DiskUsage result")
sized = [m for m in re.findall(r'"total_bytes":(\d+),"used_bytes":(\d+)', reply) if int(m[0]) > 0 and int(m[1]) > 0]
print("mounts with total_bytes > 0 and used_bytes > 0: %d" % len(sized))
if not sized:
    sys.exit("no mount with total_bytes > 0 and used_bytes > 0")
EOF
) || { echo "$out" >&2; cat /tmp/agent.log >&2; fail "DiskUsage round trip returns a measured mount"; }
echo "# DiskUsage reply: $out"
ok "DiskUsage round trip returns at least one mount with total and used bytes > 0"

rss_kb=$(awk '/^VmRSS:/{print $2}' "/proc/$AGENT_PID/status")
echo "# agent VmRSS after DiskUsage: ${rss_kb} kB"
[ "$rss_kb" -le 15360 ] || fail "agent RSS is at most 15 MB, got ${rss_kb} kB"
ok "agent RSS ${rss_kb} kB is at most 15 MB"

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
# Wait for the fake agent's socket (renamed into place once it is 660
# root:aio-ops), so the health poll below never races a missing socket.
i=0
while [ ! -S "$SOCK" ]; do
	i=$((i + 1))
	[ "$i" -le 100 ] || fail "fake agent socket appeared"
	sleep 0.1
done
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
