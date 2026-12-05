#!/bin/sh
# Runs as root inside the disposable test container. Never run this on a real host.
set -eu

D=/opt/aio-ops-test/deploy
AIO=/opt/aio-ops-test/bin/aio-ops
ok() { echo "ok - $1"; }
fail() { echo "FAIL - $1" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || fail "refusing to run outside a container"
[ ! -e /usr/local/bin/aio-ops ] || fail "start with no installed binary"

# Release layout (Ruling R3).
W=$(mktemp -d)
mkdir "$W/pkg" "$W/rel"
cp "$AIO" "$W/pkg/aio-ops"
for f in LICENSE NOTICE README.md; do echo "$f" >"$W/pkg/$f"; done
T=aio-ops-v0.0.1-x86_64-linux-musl.tar.gz
tar -czf "$W/rel/$T" -C "$W/pkg" aio-ops LICENSE NOTICE README.md
(cd "$W/rel" && sha256sum "$T" >SHA256SUMS)

# Non-root refusal.
if out=$(su -s /bin/sh nobody -c "sh $D/install.sh --from-file $W/rel/$T --no-start" 2>&1); then
	fail "install.sh refuses non-root"
fi
case "$out" in *"must run as root"*) ;; *) fail "non-root refusal says why: $out" ;; esac
ok "install.sh refuses non-root"

# Tampered tarball: fails, installs nothing.
mkdir "$W/bad"
cp "$W/rel/SHA256SUMS" "$W/bad/"
cp "$W/rel/$T" "$W/bad/$T"
printf 'tamper' >>"$W/bad/$T"
if sh "$D/install.sh" --from-file "$W/bad/$T" --no-start >/dev/null 2>&1; then
	fail "tampered tarball is rejected"
fi
[ ! -e /usr/local/bin/aio-ops ] || fail "tampered install leaves no binary"
[ ! -e /etc/systemd/system/aio-ops-agent.service ] || fail "tampered install leaves no units"
ok "tampered tarball rejected, nothing installed"

# Real install.
sh "$D/install.sh" --from-file "$W/rel/$T" --no-start >/tmp/install.out 2>&1 || { cat /tmp/install.out >&2; fail "install.sh succeeds"; }
grep -q 'journalctl -u aio-ops-server -n 50' /tmp/install.out || fail "install prints setup-link hint"
ok "install.sh --from-file --no-start succeeds"

[ "$(stat -c '%a %U' /usr/local/bin/aio-ops)" = "755 root" ] || fail "binary is 755 root"
ok "binary is 0755"
getent passwd aio-ops >/dev/null && getent group aio-ops >/dev/null || fail "user and group aio-ops exist"
ok "user and group aio-ops exist"
[ "$(stat -c '%a %U %G' /var/lib/aio-ops)" = "700 aio-ops aio-ops" ] || fail "/var/lib/aio-ops is 700 aio-ops aio-ops"
ok "/var/lib/aio-ops is 700 aio-ops:aio-ops"
[ -f /etc/aio-ops/config.toml ] || fail "config exists"
ok "config exists"

# Embedded copies must match the files in deploy/.
cmp "$D/config.example.toml" /etc/aio-ops/config.toml || fail "installed config equals config.example.toml"
for u in aio-ops-agent aio-ops-server; do
	cmp "$D/systemd/$u.service" "/etc/systemd/system/$u.service" || fail "installed $u.service equals deploy/systemd copy"
done
ok "installed config and units match deploy/ files"

# The example config parses (agent exits 2 on a bad config; timeout 124 = it started).
rc=0
AIO_OPS_AGENT_SOCKET=/tmp/example-check.sock timeout 2 /usr/local/bin/aio-ops agent --config /etc/aio-ops/config.toml >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 124 ] || fail "example config loads (agent exit $rc)"
ok "example config loads"

systemd-analyze verify /etc/systemd/system/aio-ops-*.service || fail "systemd-analyze verify"
ok "systemd-analyze verify passes"

# Idempotence: re-run keeps edited config and succeeds with existing user.
echo '# local edit' >>/etc/aio-ops/config.toml
sh "$D/install.sh" --from-file "$W/rel/$T" --no-start >/dev/null 2>&1 || fail "re-run succeeds"
grep -q '# local edit' /etc/aio-ops/config.toml || fail "re-run keeps config"
ok "re-run is idempotent and keeps config"
