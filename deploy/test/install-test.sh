#!/bin/bash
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
if out=$(su -s /bin/sh nobody -c "bash $D/install.sh --from-file $W/rel/$T --no-start" 2>&1); then
	fail "install.sh refuses non-root"
fi
case "$out" in *"must run as root"*) ;; *) fail "non-root refusal says why: $out" ;; esac
ok "install.sh refuses non-root"

# Tampered tarball: fails, installs nothing.
mkdir "$W/bad"
cp "$W/rel/SHA256SUMS" "$W/bad/"
cp "$W/rel/$T" "$W/bad/$T"
printf 'tamper' >>"$W/bad/$T"
if bash "$D/install.sh" --from-file "$W/bad/$T" --no-start >/dev/null 2>&1; then
	fail "tampered tarball is rejected"
fi
[ ! -e /usr/local/bin/aio-ops ] || fail "tampered install leaves no binary"
[ ! -e /etc/systemd/system/aio-ops-agent.service ] || fail "tampered install leaves no units"
ok "tampered tarball rejected, nothing installed"

# Asset-id extraction from a GitHub release JSON fixture (private-repo path).
cat >"$W/release.json" <<'JSON'
{"url":"https://api.github.com/repos/o/r/releases/1","id":1,"name":"v0.0.1","tag_name":"v0.0.1",
 "assets":[
  {"url":"https://api.github.com/repos/o/r/releases/assets/111","id":111,"node_id":"A","name":"SHA256SUMS","uploader":{"login":"x","id":9},"size":5},
  {"url":"https://api.github.com/repos/o/r/releases/assets/222","id":222,"node_id":"B","name":"aio-ops-v0.0.1-x86_64-linux-musl.tar.gz","uploader":{"login":"x","id":9},"size":5}
 ]}
JSON
AIO_OPS_INSTALL_LIB_ONLY=1 . "$D/install.sh"
[ "$(asset_id SHA256SUMS <"$W/release.json")" = 111 ] || fail "asset_id finds SHA256SUMS"
[ "$(asset_id aio-ops-v0.0.1-x86_64-linux-musl.tar.gz <"$W/release.json")" = 222 ] || fail "asset_id finds tarball"
[ -z "$(asset_id nope <"$W/release.json")" ] || fail "asset_id empty for missing asset"
[ "$(tag_name <"$W/release.json")" = v0.0.1 ] || fail "tag_name"
ok "release asset ids and tag parsed from API fixture"

# Real install.
bash "$D/install.sh" --from-file "$W/rel/$T" --no-start >/tmp/install.out 2>&1 || { cat /tmp/install.out >&2; fail "install.sh succeeds"; }
grep -q 'journalctl -u aio-ops-server -n 50' /tmp/install.out || fail "install prints setup-link hint"
ok "install.sh --from-file --no-start succeeds"

[ "$(stat -c '%a %U' /usr/local/bin/aio-ops)" = "755 root" ] || fail "binary is 755 root"
ok "binary is 0755"
getent group aio-ops >/dev/null || fail "group aio-ops created"
entry=$(getent passwd aio-ops) || fail "user aio-ops created"
uid=$(echo "$entry" | cut -d: -f3)
shell=$(echo "$entry" | cut -d: -f7)
[ "$uid" -lt 1000 ] || fail "aio-ops is a system user (uid $uid)"
case "$shell" in */nologin | /bin/false) ;; *) fail "aio-ops has no login shell ($shell)" ;; esac
[ ! -e /home/aio-ops ] || fail "aio-ops has no home directory"
ok "install.sh created system user and group aio-ops (uid $uid, shell $shell)"
[ "$(stat -c '%a %U %G' /var/lib/aio-ops)" = "700 aio-ops aio-ops" ] || fail "/var/lib/aio-ops is 700 aio-ops aio-ops"
ok "/var/lib/aio-ops is 700 aio-ops:aio-ops"
[ -f /etc/aio-ops/config.toml ] || fail "config exists"
ok "config exists"

# Embedded copies must match the files in deploy/. Every file under
# deploy/systemd/** counts (units and lane drop-ins); .gitkeep only keeps a
# directory in git.
cmp "$D/config.example.toml" /etc/aio-ops/config.toml || fail "installed config equals config.example.toml"
n=0
while IFS= read -r rel; do
	cmp "$D/systemd/$rel" "/etc/systemd/system/$rel" || fail "installed $rel equals deploy/systemd copy"
	n=$((n + 1))
done < <(cd "$D/systemd" && find . -type f ! -name .gitkeep | sed 's|^\./||' | sort)
[ "$n" -ge 2 ] || fail "compared the base units ($n files)"
for u in aio-ops-agent aio-ops-server; do
	[ -d "/etc/systemd/system/$u.service.d" ] || fail "drop-in directory for $u.service exists"
done
ok "installed config and $n systemd files match deploy/ files"

# The example config parses (agent exits 2 on a bad config; timeout 124 = it started).
rc=0
AIO_OPS_AGENT_SOCKET=/tmp/example-check.sock timeout 2 /usr/local/bin/aio-ops agent --config /etc/aio-ops/config.toml >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 124 ] || fail "example config loads (agent exit $rc)"
ok "example config loads"

# Verify every shipped unit together with a dummy Docker pair shaped like the
# real one (contracts §f.3), so an ordering cycle through docker.service fails here.
cat >/etc/systemd/system/docker.service <<'DUMMY'
[Unit]
After=network-online.target docker.socket containerd.service
Requires=docker.socket

[Service]
ExecStart=/bin/true
DUMMY
cat >/etc/systemd/system/docker.socket <<'DUMMY'
[Socket]
ListenStream=/run/docker-dummy.sock

[Install]
WantedBy=sockets.target
DUMMY
cat >/etc/systemd/system/containerd.service <<'DUMMY'
[Service]
ExecStart=/bin/true
DUMMY
units=()
while IFS= read -r u; do units+=("/etc/systemd/system/$u"); done < <(cd "$D/systemd" && find . -maxdepth 1 -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' \) | sed 's|^\./||' | sort)
systemd-analyze verify "${units[@]}" /etc/systemd/system/docker.service /etc/systemd/system/docker.socket /etc/systemd/system/containerd.service || fail "systemd-analyze verify"
ok "systemd-analyze verify passes over ${#units[@]} shipped units plus a dummy docker pair"
bash "$D/test/no-docker-ordering.sh" /etc/systemd/system >/dev/null || fail "installed agent unit and drop-ins do not order against docker"
ok "installed agent unit and drop-ins never order against docker or containerd"
rm -f /etc/systemd/system/docker.service /etc/systemd/system/docker.socket /etc/systemd/system/containerd.service

# Idempotence: re-run keeps edited config and succeeds with existing user.
echo '# local edit' >>/etc/aio-ops/config.toml
bash "$D/install.sh" --from-file "$W/rel/$T" --no-start >/dev/null 2>&1 || fail "re-run succeeds"
grep -q '# local edit' /etc/aio-ops/config.toml || fail "re-run keeps config"
ok "re-run is idempotent and keeps config"

# Placeholder public_url: services are not started, with a clear next step.
mkdir "$W/fakebin"
cat >"$W/fakebin/systemctl" <<'FAKE'
#!/bin/sh
echo "$*" >>"$SYSTEMCTL_LOG"
case "$*" in *is-active*) exit "${IS_ACTIVE_RC:-3}" ;; esac
FAKE
chmod +x "$W/fakebin/systemctl"
export SYSTEMCTL_LOG="$W/systemctl.log"
: >"$SYSTEMCTL_LOG"
grep -q 'public_url = "https://ops.example.com"' /etc/aio-ops/config.toml || fail "config still has placeholder"
PATH="$W/fakebin:$PATH" bash "$D/install.sh" --from-file "$W/rel/$T" >"$W/ph.out" 2>&1 || { cat "$W/ph.out" >&2; fail "install with placeholder url succeeds"; }
if grep -Eq 'start|restart|enable' "$SYSTEMCTL_LOG"; then fail "placeholder url: services must not be started ($(cat "$SYSTEMCTL_LOG"))"; fi
grep -q 'edit /etc/aio-ops/config.toml\|Edit /etc/aio-ops/config.toml' "$W/ph.out" || fail "placeholder url: message says to edit config"
grep -q 'systemctl enable --now aio-ops-agent.service aio-ops-server.service' "$W/ph.out" || fail "placeholder url: message says how to start"
ok "placeholder public_url: services not started, next step printed"

# Upgrade of a running install with the placeholder url: units are restarted.
: >"$SYSTEMCTL_LOG"
IS_ACTIVE_RC=0 PATH="$W/fakebin:$PATH" bash "$D/install.sh" --from-file "$W/rel/$T" >"$W/up.out" 2>&1 || { cat "$W/up.out" >&2; fail "upgrade with placeholder url succeeds"; }
grep -q 'restart aio-ops-agent.service aio-ops-server.service' "$SYSTEMCTL_LOG" || fail "upgrade_with_placeholder_restarts_active_units ($(cat "$SYSTEMCTL_LOG"))"
grep -q 'ops.example.com' "$W/up.out" || fail "upgrade with placeholder still warns"
if grep -q 'no services were enabled or started' "$W/up.out"; then fail "restart branch must not claim nothing was started"; fi
# Inactive units: no restart, no enable --now.
: >"$SYSTEMCTL_LOG"
IS_ACTIVE_RC=3 PATH="$W/fakebin:$PATH" bash "$D/install.sh" --from-file "$W/rel/$T" >"$W/inactive.out" 2>&1 || fail "inactive placeholder install succeeds"
if grep -Eq 'restart|enable --now' "$SYSTEMCTL_LOG"; then fail "inactive units are not started ($(cat "$SYSTEMCTL_LOG"))"; fi
grep -q 'no services were enabled or started' "$W/inactive.out" || fail "inactive placeholder install says nothing was started"
ok "upgrade_with_placeholder_restarts_active_units"

# A real public_url starts them.
sed -i 's|^public_url = .*|public_url = "https://panel.example.net"|' /etc/aio-ops/config.toml
: >"$SYSTEMCTL_LOG"
PATH="$W/fakebin:$PATH" bash "$D/install.sh" --from-file "$W/rel/$T" >"$W/real.out" 2>&1 || { cat "$W/real.out" >&2; fail "install with real url succeeds"; }
grep -q 'restart aio-ops-agent.service aio-ops-server.service' "$SYSTEMCTL_LOG" || fail "real url: services restarted ($(cat "$SYSTEMCTL_LOG"))"
ok "edited public_url: services are started"

# --uninstall. Non-root is refused, and it cannot be combined with an install source.
if out=$(su -s /bin/sh nobody -c "bash $D/install.sh --uninstall" 2>&1); then fail "--uninstall refuses non-root"; fi
case "$out" in *"must run as root"*) ;; *) fail "--uninstall non-root refusal says why: $out" ;; esac
if bash "$D/install.sh" --uninstall --from-file "$W/rel/$T" >/dev/null 2>&1; then fail "--uninstall rejects --from-file"; fi
[ -x /usr/local/bin/aio-ops ] || fail "rejected --uninstall removed nothing"

# --remove-managed is accepted only with --uninstall, and reaches the lane
# hooks as REMOVE_MANAGED (1 with the flag, 0 without). `uninstall` is stubbed
# so nothing is removed here.
if out=$(bash "$D/install.sh" --remove-managed 2>&1); then fail "--remove-managed without --uninstall is refused"; fi
case "$out" in *"--remove-managed is only valid with --uninstall"*) ;; *) fail "--remove-managed refusal says why: $out" ;; esac
if bash "$D/install.sh" --remove-managed --from-file "$W/rel/$T" --no-start >/dev/null 2>&1; then fail "--remove-managed with an install source is refused"; fi
for args in "--uninstall --remove-managed:1" "--remove-managed --uninstall:1" "--uninstall:0"; do
	got=$(AIO_OPS_INSTALL_LIB_ONLY=1 bash -c '. "$1"; shift; uninstall() { echo "REMOVE_MANAGED=$REMOVE_MANAGED"; bash -c '"'"'echo "child=$REMOVE_MANAGED"'"'"'; }; main "$@"' _ "$D/install.sh" ${args%%:*} 2>&1) || fail "main ${args%%:*} succeeds: $got"
	[ "$got" = "REMOVE_MANAGED=${args##*:}
child=${args##*:}" ] || fail "main ${args%%:*} exports REMOVE_MANAGED=${args##*:}: $got"
done
[ -x /usr/local/bin/aio-ops ] || fail "the --remove-managed parse checks removed nothing"
ok "--remove-managed is accepted only with --uninstall and exported to the hooks"

# A failing lane hook aborts before anything is removed. Each hook runs in a
# fresh shell (an `if` around a subshell would switch set -e off and hide the
# bug). The stub fails in the middle of its body: `false; true` only aborts if
# set -e applies inside the hook.
for lane in m0d m1 m2 m3 m4; do
	rc=0
	AIO_OPS_INSTALL_LIB_ONLY=1 bash -c '. "$1"; eval "uninstall_$2() { false; true; }"; uninstall' _ "$D/install.sh" "$lane" >"$W/abort.out" 2>&1 || rc=$?
	[ "$rc" -ne 0 ] || fail "a failing uninstall_$lane hook aborts"
	[ -x /usr/local/bin/aio-ops ] && [ -f /etc/systemd/system/aio-ops-agent.service ] && [ -f /etc/systemd/system/aio-ops-server.service ] || fail "aborted uninstall_$lane removed nothing"
	grep -q "uninstall_$lane failed; nothing was removed" "$W/abort.out" || fail "aborted uninstall names uninstall_$lane: $(cat "$W/abort.out")"
done
ok "--uninstall refuses non-root and aborts on a failing lane hook"

: >"$SYSTEMCTL_LOG"
# The server unit "is not loaded" (systemctl fails for it): the agent unit is still disabled.
mkdir "$W/failbin"
cat >"$W/failbin/systemctl" <<'FAKE'
#!/bin/sh
echo "$*" >>"$SYSTEMCTL_LOG"
case "$*" in *aio-ops-server.service*) exit 5 ;; esac
FAKE
chmod +x "$W/failbin/systemctl"
PATH="$W/failbin:$PATH" bash "$D/install.sh" --uninstall >"$W/un.out" 2>&1 || { cat "$W/un.out" >&2; fail "--uninstall succeeds"; }
grep -qx 'disable --now aio-ops-server.service' "$SYSTEMCTL_LOG" || fail "uninstall disables the server unit on its own ($(cat "$SYSTEMCTL_LOG"))"
grep -qx 'disable --now aio-ops-agent.service' "$SYSTEMCTL_LOG" || fail "uninstall disables the agent unit on its own, even when the server unit failed ($(cat "$SYSTEMCTL_LOG"))"
[ ! -e /usr/local/bin/aio-ops ] || fail "uninstall removes the binary"
for u in aio-ops-agent aio-ops-server; do
	[ ! -e "/etc/systemd/system/$u.service" ] || fail "uninstall removes $u.service"
	[ ! -e "/etc/systemd/system/$u.service.d" ] || fail "uninstall removes the empty $u.service.d"
done
[ -f /etc/aio-ops/config.toml ] || fail "uninstall keeps /etc/aio-ops"
[ -d /var/lib/aio-ops ] || fail "uninstall keeps /var/lib/aio-ops"
getent passwd aio-ops >/dev/null || fail "uninstall keeps the aio-ops user"
# Running it again on a removed install still succeeds.
PATH="$W/fakebin:$PATH" bash "$D/install.sh" --uninstall >/dev/null 2>&1 || fail "--uninstall is idempotent"
ok "--uninstall removes units and binary, keeps config, data and user, and is idempotent"

# The install that follows an uninstall works again.
bash "$D/install.sh" --from-file "$W/rel/$T" --no-start >/dev/null 2>&1 || fail "reinstall after uninstall"
[ -x /usr/local/bin/aio-ops ] && [ -f /etc/systemd/system/aio-ops-server.service ] || fail "reinstall restores binary and units"
ok "reinstall after uninstall"
