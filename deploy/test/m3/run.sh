#!/bin/bash
# Owned by M3 (contracts §h). Other lanes: do not edit.
# The vault's install test. Runs as root inside the disposable systemd
# container that `make m3-container-test` starts (deploy/test/m3/Dockerfile).
# Never run this on a real host. Keys and kits are made at run time and never
# printed.
set -eu

D=/opt/aio-ops-test/deploy
AIO=/opt/aio-ops-test/bin/aio-ops
ENC=/etc/credstore.encrypted/aio-ops-vault
PLAIN=/etc/credstore/aio-ops-vault
DROPINS=/etc/systemd/system/aio-ops-server.service.d
DB=/var/lib/aio-ops/aio-ops.db
BASE=http://127.0.0.1:8484
ok() { echo "ok - $1"; }
# What systemd made of the server's credentials: names, sizes and modes only,
# never contents.
diag() {
	local pid kv
	echo "--- diagnostics" >&2
	systemctl show -p ActiveState,DropInPaths,LoadCredentialEncrypted,LoadCredential,MainPID aio-ops-server.service >&2 || true
	grep -E ' / / | /run(/credentials[^ ]*)? ' /proc/1/mountinfo | cut -d' ' -f5-7 >&2 || true
	ls -la /run/credentials/aio-ops-server.service >&2 || true
	pid=$(systemctl show -p MainPID --value aio-ops-server.service 2>/dev/null || true)
	if [ -n "$pid" ] && [ "$pid" != 0 ]; then
		# NUL-delimited, so a value holding a newline cannot pose as a name.
		printf 'server env names:' >&2
		while IFS= read -r -d '' kv; do printf ' %s' "${kv%%=*}" >&2; done </proc/"$pid"/environ || true
		echo >&2
		nsenter -t "$pid" -m ls -la /run/credentials/aio-ops-server.service >&2 || true
	fi
	# The server's own lines and systemd's lines about the unit (-u matches both).
	journalctl -b --no-pager -o cat -u aio-ops-server.service | grep -i credential | tail -n 20 >&2 || true
}
fail() {
	echo "FAIL - $1" >&2
	journalctl -u aio-ops-server -n 30 --no-pager -o cat >&2 || true
	diag
	exit 1
}

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || fail "refusing to run outside a container"
[ ! -e /usr/local/bin/aio-ops ] || fail "start with no installed binary"

for _ in $(seq 60); do
	s=$(systemctl is-system-running 2>/dev/null || true)
	case "$s" in running | degraded) break ;; esac
	sleep 1
done
case "$s" in running | degraded) ;; *) fail "systemd is up (state: $s)" ;; esac
ok "systemd $(systemctl --version | head -n 1 | cut -d' ' -f2) is PID 1 ($s)"

# Booted by the kernel, systemd marks / rshared (mount_setup), but it leaves
# propagation alone inside a container, and Docker sets up the container's
# mounts private. systemd mounts each service's credentials in a forked
# helper's own mount namespace and relies on propagation to carry that ramfs
# to /run/credentials/<unit>: with private mounts the unit still starts, with
# $CREDENTIALS_DIRECTORY pointing at an empty directory. Do what systemd does
# on a real host, so the shipped unit's credential reaches the server.
# (Rootless podman cannot remount /; there systemd cannot mount credentials
# at all and writes them into the plain directory, see M3_RELAX_AF below.)
if [ "${M3_RELAX_AF:-0}" != 1 ] && ! grep -qE '^[0-9]+ [0-9]+ [^ ]+ / / .* shared:[0-9]+' /proc/1/mountinfo; then
	mount --make-rshared / || fail "make / rshared so credential mounts propagate"
	echo "note - / was a private mount (container default); made it rshared as systemd does at boot"
fi

# Rootless podman only (M3_RELAX_AF=1, set by mk/m3.mk): there, the server
# unit's RestrictAddressFamilies= makes systemd keep CAP_SYS_ADMIN, which the
# container lacks, and granting it breaks the credential mount. A runtime
# override in /run (never shipped, untouched by install/uninstall) clears that
# one line; every other line of the shipped unit and drop-ins applies. Docker
# in CI runs the unit unchanged.
if [ "${M3_RELAX_AF:-0}" = 1 ]; then
	mkdir -p /run/systemd/system/aio-ops-server.service.d
	printf '[Service]\nRestrictAddressFamilies=\n' >/run/systemd/system/aio-ops-server.service.d/99-m3-rootless-test.conf
	systemctl daemon-reload
	echo "note - rootless podman: RestrictAddressFamilies= cleared by a /run override for this test"
fi

# Release layout, as in deploy/test/install-test.sh.
W=$(mktemp -d)
mkdir "$W/pkg" "$W/rel"
cp "$AIO" "$W/pkg/aio-ops"
for f in LICENSE NOTICE README.md; do echo "$f" >"$W/pkg/$f"; done
T=aio-ops-v0.0.1-x86_64-linux-musl.tar.gz
tar -czf "$W/rel/$T" -C "$W/pkg" aio-ops LICENSE NOTICE README.md
(cd "$W/rel" && sha256sum "$T" >SHA256SUMS)

# Downloads the recovery kit through the API into KIT; the vault turns unlocked.
KIT=""
make_kit() {
	local csrf
	csrf=$(api "$BASE/api/session" | grep -o '"csrf_token":"[^"]*"' | cut -d'"' -f4)
	[ -n "$csrf" ] || fail "GET /api/session gives a CSRF token"
	api -X POST -H "x-csrf-token: $csrf" "$BASE/api/vault/recovery-kit" >"$W/kit.json"
	KIT=$(grep -o '"kit":"[^"]*"' "$W/kit.json" | cut -d'"' -f4)
	rm -f "$W/kit.json"
	[ "${#KIT}" -eq 67 ] || fail "POST /api/vault/recovery-kit returns a kit"
	expect_state unlocked "after the kit"
}

install_full() { bash "$D/install.sh" --from-file "$W/rel/$T" --no-start; }
# install.sh with an empty install_m3: an install from before the vault.
install_without_m3() {
	AIO_OPS_INSTALL_LIB_ONLY=1 bash -c '. "$1"; shift; install_m3() { :; }; main "$@"' _ "$D/install.sh" --from-file "$W/rel/$T" --no-start
}
sum() { sha256sum "$1" | cut -d' ' -f1; }

start_server() {
	systemctl start aio-ops-agent.service aio-ops-server.service || fail "the units start"
	wait_server
}
wait_server() {
	for _ in $(seq 60); do
		if [ "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/health")" = 200 ]; then return 0; fi
		sleep 0.5
	done
	fail "the server answers /api/health"
}

# An owner with a passkey and a session that holds sudo and secrets, written
# straight into the database (as the server user). The token is random.
TOKEN=""
seed_session() {
	local now hash
	now=$(date +%s)
	TOKEN=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')
	hash=$(printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1)
	runuser -u aio-ops -- sqlite3 "$DB" "
		INSERT OR IGNORE INTO users (id, username, display_name, role, created_at)
			VALUES ('m3u1', 'owner', 'Owner', 'owner', $now);
		INSERT OR IGNORE INTO passkeys (id, user_id, credential_id, passkey, name, created_at)
			VALUES ('m3p1', 'm3u1', x'01', '{}', 'k', $now);
		DELETE FROM sessions WHERE id = 'm3s1';
		INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen_at, expires_at, sudo_until, secrets_until)
			VALUES ('m3s1', x'$hash', 'm3u1', $now, $now, $((now + 86400)), $((now + 3600)), $((now + 3600)));" ||
		fail "seed an owner session"
}
api() { curl -s -b "aio_session=$TOKEN" "$@"; }
vault_state() { api "$BASE/api/vault/status" | grep -o '"state":"[^"]*"' | cut -d'"' -f4; }
expect_state() { # STATE WHAT
	local got
	got=$(vault_state)
	[ "$got" = "$1" ] || fail "$2: GET /api/vault/status says $1 (got '$got': $(api "$BASE/api/vault/status"))"
}
# No server log line and no command output may hold a secret.
assert_absent() { # NEEDLE WHAT FILE...
	local needle=$1 what=$2
	shift 2
	if grep -qiF -- "$needle" "$@" 2>/dev/null; then fail "$what leaked"; fi
	if journalctl -u aio-ops-server -o cat --no-pager | grep -qiF -- "$needle"; then fail "$what leaked into the server log"; fi
}
check_credential() { # PATH
	[ -f "$1" ] || fail "credential $1 exists"
	[ "$(stat -c '%a %U %G' "$1")" = "400 root root" ] || fail "$1 is 0400 root:root ($(stat -c '%a %U %G' "$1"))"
	[ "$(stat -c '%a %U' "$(dirname "$1")")" = "700 root" ] || fail "$(dirname "$1") is 0700 root"
	case "$(realpath "$1")" in /var/lib/aio-ops/*) fail "$1 is outside the data dir" ;; esac
}
verify_units() {
	systemd-analyze verify /etc/systemd/system/aio-ops-agent.service /etc/systemd/system/aio-ops-server.service ||
		fail "systemd-analyze verify over the units and drop-ins"
}
wipe() {
	systemctl stop aio-ops-server.service aio-ops-agent.service 2>/dev/null || true
	bash "$D/install.sh" --uninstall >/dev/null
	rm -rf /var/lib/aio-ops /etc/credstore.encrypted /etc/credstore
}

# --- 1. install.sh creates the credential through the host-key path.
install_full >"$W/install.out" 2>&1 || { cat "$W/install.out" >&2; fail "install.sh succeeds"; }
grep -q "Created the vault unlock key $ENC (encrypted by systemd-creds)" "$W/install.out" || fail "install says it created $ENC: $(cat "$W/install.out")"
check_credential "$ENC"
[ ! -e "$PLAIN" ] || fail "no plain credential next to the encrypted one"
[ -f /var/lib/systemd/credential.secret ] || fail "systemd-creds used the host key"
cmp "$D/systemd/aio-ops-server.service.d/30-m3-vault.conf" "$DROPINS/30-m3-vault.conf" || fail "installed drop-in equals the deploy copy"
[ ! -e "$DROPINS/31-m3-vault-plain.conf" ] || fail "no plain drop-in for an encrypted key"
ok "install.sh created $ENC (host key, 0400 root, dir 0700, outside /var/lib/aio-ops) and the drop-in"
verify_units
ok "systemd-analyze verify passes over the units and drop-ins"

# --- 2. The server reads it through \$CREDENTIALS_DIRECTORY.
start_server
seed_session
expect_state needs_recovery_kit "the server loaded the unlock key"
journalctl -u aio-ops-server -o cat --no-pager | sed 's/\x1b\[[0-9;]*m//g' | grep -q 'vault started.*initialized=true' || fail "the server created the keyring at start"
grep -q '^LimitCORE=0$' "$DROPINS/30-m3-vault.conf" && [ "$(systemctl show -p LimitCORE --value aio-ops-server.service)" = 0 ] || fail "LimitCORE=0 applies"
ok "the server reads the credential and GET /api/vault/status says needs_recovery_kit"
"$AIO" vault status >"$W/st.out" 2>&1 || fail "vault status runs as root"
grep -q '^State: needs_recovery_kit$' "$W/st.out" || fail "vault status: $(cat "$W/st.out")"
ok "aio-ops vault status (root, drops to aio-ops) prints needs_recovery_kit"

# --- 3. Re-running install.sh and init keeps the key.
before=$(sum "$ENC")
install_full >/dev/null 2>&1 || fail "re-run succeeds"
[ "$(sum "$ENC")" = "$before" ] || fail "re-run keeps the credential"
"$AIO" vault init >"$W/init.out" 2>&1 || { cat "$W/init.out" >&2; fail "vault init on an installed host succeeds"; }
grep -q "Kept the unlock key $ENC" "$W/init.out" || fail "init says it kept the key: $(cat "$W/init.out")"
[ "$(sum "$ENC")" = "$before" ] || fail "init keeps the credential"
wait_server
expect_state needs_recovery_kit "after init"
ok "install.sh and vault init leave an existing key untouched"

# --- 4. Rotation waits for the kit (C37); a recovery kit (owner session
# with sudo and secrets), then rotation.
if "$AIO" vault init --rotate-unlock >"$W/norot.out" 2>&1; then fail "rotation refuses before the recovery kit"; fi
grep -qx 'Download the recovery kit first, then rotate.' "$W/norot.out" || fail "rotation says to download the kit first: $(cat "$W/norot.out")"
[ "$(sum "$ENC")" = "$before" ] || fail "a refused rotation keeps the credential"
[ -z "$(find /etc/credstore.encrypted -name '.aio-ops-vault*')" ] || fail "a refused rotation leaves no staged file"
ok "vault init --rotate-unlock refuses in needs_recovery_kit and changes nothing"
make_kit
"$AIO" vault init --rotate-unlock >"$W/rot.out" 2>&1 || { cat "$W/rot.out" >&2; fail "vault init --rotate-unlock succeeds"; }
grep -q "^Rotated the unlock key $ENC (encrypted by systemd-creds).$" "$W/rot.out" || fail "rotation rewrapped: $(cat "$W/rot.out")"
grep -q "Restarted aio-ops-server.service" "$W/rot.out" || fail "rotation restarted the server: $(cat "$W/rot.out")"
[ "$(sum "$ENC")" != "$before" ] || fail "rotation replaced the credential"
check_credential "$ENC"
[ -z "$(find /etc/credstore.encrypted -name '.aio-ops-vault*')" ] || fail "rotation left no staged file"
wait_server
expect_state unlocked "the rotated key opens the vault"
[ "$(runuser -u aio-ops -- sqlite3 "$DB" "SELECT actor_kind || ':' || actor_id FROM audit_log WHERE action = 'vault.unlock_key_rotated'")" = cli:root ] ||
	fail "rotation is audited as cli:root"
ok "vault init --rotate-unlock rewraps under a new key, audits it and restarts the server"

# --- 5. recover: refusals, then a restore onto a host with another key.
if "$AIO" vault recover </dev/null >"$W/rec.out" 2>&1; then fail "recover refuses while the server runs"; fi
grep -qx 'Stop the server first: systemctl stop aio-ops-server' "$W/rec.out" || fail "recover says to stop the server: $(cat "$W/rec.out")"
systemctl stop aio-ops-server.service
last=${KIT: -1}
if [ "$last" = A ]; then bad="${KIT%?}B"; else bad="${KIT%?}A"; fi
if printf '%s\n' "$bad" | "$AIO" vault recover >"$W/bad.out" 2>&1; then fail "recover_rejects_bad_kit_checksum"; fi
grep -q 'checksum does not match' "$W/bad.out" || fail "recover_rejects_bad_kit_checksum names the checksum: $(cat "$W/bad.out")"
assert_absent "${KIT:0:9}" "the kit" "$W/bad.out"
ok "recover refuses while the server runs and rejects a bad kit checksum without echoing it"
# A database restored on a host with a different unlock key: sealed, never re-initialised.
rm -f "$ENC"
"$AIO" vault init >"$W/init2.out" 2>&1 || fail "vault init makes a new key"
grep -q 'is not running' "$W/init2.out" || fail "init leaves a stopped server stopped: $(cat "$W/init2.out")"
start_server
expect_state sealed "a foreign unlock key"
api "$BASE/api/vault/status" | grep -q '"sealed_reason":"wrong_unlock_key"' || fail "sealed reason is wrong_unlock_key"
systemctl stop aio-ops-server.service
printf '%s\n' "$KIT" | "$AIO" vault recover >"$W/ok.out" 2>&1 || { cat "$W/ok.out" >&2; fail "recover with the kit succeeds"; }
grep -q '^Recovered' "$W/ok.out" && grep -q 'systemctl start aio-ops-server' "$W/ok.out" || fail "recover prints next steps: $(cat "$W/ok.out")"
assert_absent "${KIT:0:9}" "the kit" "$W/ok.out"
assert_absent "$(tr -d -- '-' <<<"$KIT" | cut -c1-12)" "the kit" "$W/ok.out"
[ "$(runuser -u aio-ops -- sqlite3 "$DB" "SELECT actor_kind || ':' || actor_id FROM audit_log WHERE action = 'vault.recovered'")" = cli:root ] ||
	fail "recover is audited as cli:root"
start_server
expect_state unlocked "after recover"
ok "a foreign key reads sealed (wrong_unlock_key); recover with the kit rewraps, audits cli:root and the vault opens"

# --- 6. Uninstall keeps the key.
systemctl stop aio-ops-server.service aio-ops-agent.service
bash "$D/install.sh" --uninstall >"$W/un.out" 2>&1 || fail "uninstall succeeds"
grep -qx "Kept $ENC: delete it only if you have your recovery kit." "$W/un.out" || fail "uninstall names the kept key: $(cat "$W/un.out")"
[ -f "$ENC" ] || fail "uninstall keeps the credential"
[ ! -e "$DROPINS" ] || fail "uninstall removes the drop-in (and the empty directory)"
ok "uninstall removes the drop-in and keeps the credential"
rm -rf /var/lib/aio-ops /etc/credstore.encrypted /etc/credstore

# --- 7. An install without the M3 function, then vault init: the same state.
install_without_m3 >/dev/null 2>&1 || fail "install without install_m3 succeeds"
[ ! -e "$ENC" ] && [ ! -e "$PLAIN" ] && [ ! -e "$DROPINS/30-m3-vault.conf" ] || fail "no credential or drop-in without install_m3"
start_server
seed_session
expect_state not_set_up "no unlock key"
"$AIO" vault init >"$W/init3.out" 2>&1 || { cat "$W/init3.out" >&2; fail "vault init succeeds"; }
grep -q "Created the unlock key $ENC (encrypted by systemd-creds)" "$W/init3.out" || fail "init created $ENC: $(cat "$W/init3.out")"
check_credential "$ENC"
cmp "$D/systemd/aio-ops-server.service.d/30-m3-vault.conf" "$DROPINS/30-m3-vault.conf" || fail "init's drop-in equals the deploy copy"
verify_units
wait_server
expect_state needs_recovery_kit "after vault init"
ok "install without install_m3, then vault init, ends in needs_recovery_kit with the same credential and drop-in"
wipe

# --- 8. systemd-creds cannot encrypt: the plain fallback, from install.sh and from init.
# The stub lives on an exec mount: Docker's --tmpfs /tmp is noexec, and a
# stub that cannot run is skipped for the real systemd-creds further on PATH.
NOCREDS=$(mktemp -d /var/tmp/aio-ops-m3-nocreds.XXXXXX)
printf '#!/bin/sh\nexit 1\n' >"$NOCREDS/systemd-creds"
chmod +x "$NOCREDS/systemd-creds"
[ "$(PATH="$NOCREDS:$PATH" command -v systemd-creds)" = "$NOCREDS/systemd-creds" ] || fail "the systemd-creds stub comes first on PATH"
[ "$(PATH="$NOCREDS:$PATH" bash -c 'systemd-creds; echo $?' 2>&1)" = 1 ] || fail "the systemd-creds stub is executable (exec mount)"
PATH="$NOCREDS:$PATH" install_full >"$W/plain.out" 2>&1 || { cat "$W/plain.out" >&2; fail "install with the plain fallback succeeds"; }
grep -q "Created the vault unlock key $PLAIN (unencrypted" "$W/plain.out" || fail "install says it stored $PLAIN: $(cat "$W/plain.out")"
check_credential "$PLAIN"
[ "$(stat -c %s "$PLAIN")" -eq 32 ] || fail "the plain key is 32 bytes"
[ ! -e "$ENC" ] && [ ! -e /etc/credstore.encrypted ] || fail "no encrypted store left behind"
[ -f "$DROPINS/31-m3-vault-plain.conf" ] || fail "the plain drop-in is written"
if grep -q '^LoadCredentialEncrypted=$' "$DROPINS/31-m3-vault-plain.conf"; then fail "the plain drop-in never resets LoadCredentialEncrypted="; fi
cp "$DROPINS/31-m3-vault-plain.conf" "$W/plain-dropin.sh.conf"
verify_units
start_server
seed_session
expect_state needs_recovery_kit "the server loads the plain key"
keyhex=$(od -An -tx1 "$PLAIN" | tr -d ' \n')
assert_absent "$keyhex" "the plain unlock key" "$W/plain.out"
ok "plain fallback: $PLAIN (0400, dir 0700) plus 31-m3-vault-plain.conf, and the server loads it"
make_kit
PATH="$NOCREDS:$PATH" "$AIO" vault init --rotate-unlock >"$W/prot.out" 2>&1 || { cat "$W/prot.out" >&2; fail "plain rotation succeeds"; }
[ "$(od -An -tx1 "$PLAIN" | tr -d ' \n')" != "$keyhex" ] || fail "plain rotation replaced the key"
check_credential "$PLAIN"
[ -z "$(find /etc/credstore -name '.aio-ops-vault*')" ] || fail "plain rotation left no staged file"
wait_server
expect_state unlocked "the rotated plain key opens the vault"
ok "plain rotation rewraps and the server opens the vault"
wipe
install_without_m3 >/dev/null 2>&1 || fail "install without install_m3 succeeds"
start_server
PATH="$NOCREDS:$PATH" "$AIO" vault init >"$W/pinit.out" 2>&1 || { cat "$W/pinit.out" >&2; fail "plain vault init succeeds"; }
grep -q "Created the unlock key $PLAIN (unencrypted" "$W/pinit.out" || fail "init stored $PLAIN: $(cat "$W/pinit.out")"
check_credential "$PLAIN"
cmp "$W/plain-dropin.sh.conf" "$DROPINS/31-m3-vault-plain.conf" || fail "init's plain drop-in equals install.sh's"
wait_server
seed_session
expect_state needs_recovery_kit "after plain vault init"
ok "plain vault init writes the same files as install.sh and the server opens the vault"
rm -rf -- "$NOCREDS"

# --- 9. vault.unlock_key_file and no systemd credential: the drop-in names a
# credential that does not exist, and the server still starts and reads the
# file. Last, because the config (kept by uninstall) is restored afterwards.
wipe
install_without_m3 >/dev/null 2>&1 || fail "install without install_m3 succeeds"
cp /etc/aio-ops/config.toml "$W/config.toml.orig"
KF=/etc/aio-ops/vault.key
printf '\n[vault]\nunlock_key_file = "%s"\n' "$KF" >>/etc/aio-ops/config.toml
(umask 077 && head -c 32 /dev/urandom >"$KF")
chown aio-ops:aio-ops "$KF"
chmod 0400 "$KF"
install_full >"$W/kf.out" 2>&1 || { cat "$W/kf.out" >&2; fail "install with vault.unlock_key_file succeeds"; }
grep -qx "vault.unlock_key_file is set in /etc/aio-ops/config.toml; no vault credential was created." "$W/kf.out" ||
	fail "install says it created no credential: $(cat "$W/kf.out")"
[ ! -e "$ENC" ] && [ ! -e "$PLAIN" ] || fail "no systemd credential with vault.unlock_key_file"
cmp "$D/systemd/aio-ops-server.service.d/30-m3-vault.conf" "$DROPINS/30-m3-vault.conf" || fail "the shipped drop-in is installed"
[ ! -e "$DROPINS/31-m3-vault-plain.conf" ] || fail "no plain drop-in without a plain credential"
verify_units
start_server
systemctl is-active --quiet aio-ops-server.service || fail "the server unit is active without its credential"
seed_session
expect_state needs_recovery_kit "the server reads vault.unlock_key_file"
[ "$(systemctl show -p LimitCORE --value aio-ops-server.service)" = 0 ] || fail "LimitCORE=0 applies with vault.unlock_key_file"
if "$AIO" vault init >"$W/kfinit.out" 2>&1; then fail "vault init refuses a credential with vault.unlock_key_file"; fi
grep -q 'The config sets vault.unlock_key_file' "$W/kfinit.out" || fail "init names vault.unlock_key_file: $(cat "$W/kfinit.out")"
[ ! -e "$ENC" ] && [ ! -e "$PLAIN" ] || fail "vault init wrote no credential"
ok "vault.unlock_key_file: no credential, the drop-in with LoadCredentialEncrypted= still starts the server, which reads the file; init refuses"
wipe
cp "$W/config.toml.orig" /etc/aio-ops/config.toml
rm -f "$KF"

echo "all m3 container checks passed"
