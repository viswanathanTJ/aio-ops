#!/usr/bin/env bash
# M4 sandbox container test. Runs as root inside deploy/test/m4/Dockerfile's
# image with systemd as PID 1 (scripts/m4-backup-test.sh starts it). It
# installs AIO Ops with ./deploy/install.sh, then checks:
#   1. install_m4: the aio-ops-backup user, the dirs of spec §6.3 and the
#      two 40-m4-backup.conf drop-ins (and that a server restart leaves the
#      root-owned bases alone, reconcile Q12);
#   2. a WorkerStart from m4-agent-probe (uid aio-ops) makes a unit whose
#      `systemctl show` equals the agent's golden (Task 8), and nothing shows
#      the nonce (unit properties, /proc/*/cmdline, the journal);
#   3. inside that worker (the m4-sandbox-test self-test lines in its
#      journal): identity, capabilities, groups, CPUs, what it cannot read,
#      what it can, the rw binds and a refused agent socket;
#   4. a symlink escape inside a backup root is refused;
#   5. worker memory peak on the fixture and the agent's RSS;
#   6. the self backup end to end to local + SFTP + WebDAV, then `partial`
#      with WebDAV down, then `aio-ops backup recover` of aio-ops.db;
#   7. uninstall_m4 (drop-ins always; the user only with --remove-managed).
# Observed values go to $OUT/observed.txt.
#
# Env: M4_OUT (default /m4-out), M4_FIXTURE_FILES (200000),
#      M4_FIXTURE_MB (1024), M4_WORKER_PEAK_LIMIT_KB (262144; over it is a
#        WARN only, per R-CPU),
#      M4_AGENT_RSS_LIMIT_KB (15360).
set -euo pipefail

OUT=${M4_OUT:-/m4-out}
FIXTURE_FILES=${M4_FIXTURE_FILES:-200000}
FIXTURE_MB=${M4_FIXTURE_MB:-1024}
WORKER_PEAK_LIMIT_KB=${M4_WORKER_PEAK_LIMIT_KB:-262144}
AGENT_RSS_LIMIT_KB=${M4_AGENT_RSS_LIMIT_KB:-15360}
T=/opt/aio-ops-test
BIN=$T/bin
D=$T/deploy
W=/root/m4
PROBE=$BIN/m4-agent-probe
mkdir -p "$OUT" "$W"
chmod 700 "$W"
: >"$OUT/observed.txt"

step() { printf '\n== %s\n' "$*"; }
ok() { echo "ok - $*"; }
fail() {
	echo "FAIL - $*" >&2
	exit 1
}
observe() { echo "$1 $2" | tee -a "$OUT/observed.txt"; }
rand_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
# Runs a command as the server user, as the server unit would: uid and
# group aio-ops plus, with --backup-group, the supplementary aio-ops-backup.
as_server() {
	local groups=--clear-groups
	if [ "$1" = --backup-group ]; then
		groups=--groups=$(getent group aio-ops-backup | cut -d: -f3)
		shift
	fi
	setpriv --reuid=aio-ops --regid=aio-ops "$groups" -- "$@"
}
# Number of CPUs in a cpulist such as 0-3,8.
cpu_count() {
	local n=0 part lo hi
	for part in ${1//,/ }; do
		lo=${part%-*}
		hi=${part#*-}
		n=$((n + hi - lo + 1))
	done
	echo "$n"
}
mode_of() { stat -c '%a %U %G' "$1"; }
wait_for() { # wait_for SECS DESC CMD...
	local secs=$1 desc=$2
	shift 2
	for _ in $(seq $((secs * 5))); do
		"$@" >/dev/null 2>&1 && return 0
		sleep 0.2
	done
	fail "timed out waiting for $desc"
}

step "systemd is PID 1"
[ "$(cat /proc/1/comm)" = systemd ] || fail "PID 1 is systemd"
# `exec` can come before systemd's bus is up: retry until it answers.
state=""
for _ in $(seq 120); do
	state=$(systemctl is-system-running --wait 2>/dev/null || true)
	case "$state" in running | degraded) break ;; esac
	sleep 0.5
done
case "$state" in running | degraded) ok "system is $state" ;; *) fail "systemd state $state" ;; esac
CPUS=$(nproc)
observe container_cpus "$CPUS"

step "install"
mkdir "$W/rel"
cp "$BIN/aio-ops" "$W/rel/aio-ops"
tar -C "$W/rel" -czf "$W/rel/aio-ops-v0.0.0-x86_64-linux-musl.tar.gz" aio-ops
(cd "$W/rel" && sha256sum aio-ops-v0.0.0-x86_64-linux-musl.tar.gz >SHA256SUMS)
if command -v ssh >/dev/null; then
	mv /usr/bin/ssh /usr/bin/ssh.m4-hidden
	"$D/install.sh" --from-file "$W/rel/aio-ops-v0.0.0-x86_64-linux-musl.tar.gz" --no-start >"$W/install-nossh.out" 2>&1 ||
		{ cat "$W/install-nossh.out" >&2; fail "install.sh succeeds without the ssh client"; }
	mv /usr/bin/ssh.m4-hidden /usr/bin/ssh
	grep -q "openssh-client" "$W/install-nossh.out" || fail "install.sh warns about the missing openssh-client"
	ok "install.sh without ssh warns and continues: $(grep openssh-client "$W/install-nossh.out")"
fi
"$D/install.sh" --from-file "$W/rel/aio-ops-v0.0.0-x86_64-linux-musl.tar.gz" --no-start >"$W/install.out" 2>&1 ||
	{ cat "$W/install.out" >&2; fail "install.sh (again, with ssh) succeeds"; }
! grep -q "openssh-client" "$W/install.out" || fail "no ssh warning when ssh is present"
ok "install.sh --from-file --no-start, twice (idempotent)"

step "install_m4: user, dirs, drop-ins"
entry=$(getent passwd aio-ops-backup) || fail "user aio-ops-backup exists"
B_UID=$(echo "$entry" | cut -d: -f3)
B_GID=$(echo "$entry" | cut -d: -f4)
home=$(echo "$entry" | cut -d: -f6)
shell=$(echo "$entry" | cut -d: -f7)
[ "$B_UID" -lt 1000 ] || fail "aio-ops-backup is a system user (uid $B_UID)"
case "$shell" in */nologin | /bin/false) ;; *) fail "aio-ops-backup has no login shell ($shell)" ;; esac
[ ! -e "$home" ] || fail "aio-ops-backup has no home directory ($home exists)"
[ "$(getent group aio-ops-backup | cut -d: -f3)" = "$B_GID" ] || fail "primary group is aio-ops-backup"
# No group lists aio-ops-backup as a member, and aio-ops-backup has no members.
! getent group | awk -F: '{print $4}' | tr , '\n' | grep -qx aio-ops-backup || fail "aio-ops-backup is in no other group"
[ -z "$(getent group aio-ops-backup | cut -d: -f4)" ] || fail "group aio-ops-backup has no members"
ok "aio-ops-backup: system uid $B_UID, gid $B_GID, shell $shell, no home, no other group"
observe backup_uid "$B_UID"
observe backup_gid "$B_GID"
check_dirs() {
	local want
	while read -r path want; do
		[ "$(mode_of "$path")" = "$want" ] || fail "$path is '$want' (got '$(mode_of "$path")')"
	done <<'DIRS'
/var/lib/aio-ops 700 aio-ops aio-ops
/var/lib/aio-ops/spool 711 root root
/var/lib/aio-ops/restore 711 root root
/var/lib/aio-ops/self-copy 711 root root
/var/cache/aio-ops 755 root root
/var/cache/aio-ops/backup 700 aio-ops-backup aio-ops-backup
/var/backups/aio-ops 711 root root
DIRS
}
check_dirs
ok "spec §6.3 dirs have their owners and modes"
for u in agent server; do
	cmp "$D/systemd/aio-ops-$u.service.d/40-m4-backup.conf" "/etc/systemd/system/aio-ops-$u.service.d/40-m4-backup.conf" ||
		fail "installed $u drop-in equals the deploy copy"
done
! grep -Eq '^(After|Before)=' /etc/systemd/system/aio-ops-*.service.d/40-m4-backup.conf || fail "drop-ins order nothing"
systemd-analyze verify /etc/systemd/system/aio-ops-agent.service /etc/systemd/system/aio-ops-server.service >"$W/verify.out" 2>&1 ||
	{ cat "$W/verify.out" >&2; fail "systemd-analyze verify of both units"; }
ok "drop-ins installed byte-identical; systemd-analyze verify passes"

step "start the services"
sed -i 's|^public_url = .*|public_url = "https://m4.example.com"|' /etc/aio-ops/config.toml
systemctl daemon-reload
systemctl enable --now aio-ops-agent.service aio-ops-server.service >/dev/null 2>&1
wait_for 20 "backup.sock" test -S /run/aio-ops-server/backup.sock
wait_for 20 "agent.sock" test -S /run/aio-ops/agent.sock
[ "$(mode_of /run/aio-ops-server/backup.sock)" = "660 aio-ops aio-ops-backup" ] ||
	fail "backup.sock is 660 aio-ops:aio-ops-backup (got $(mode_of /run/aio-ops-server/backup.sock))"
ok "server bound backup.sock 0660 aio-ops:aio-ops-backup"
rwp=$(systemctl show -p ReadWritePaths --value aio-ops-agent.service)
for p in /var/lib/aio-ops/spool /var/lib/aio-ops/restore /var/lib/aio-ops/self-copy /var/backups/aio-ops /var/cache/aio-ops; do
	grep -q -- "-$p\b" <<<"$rwp" || fail "agent ReadWritePaths has -$p ($rwp)"
done
[ "$(systemctl show -p SupplementaryGroups --value aio-ops-server.service)" = aio-ops-backup ] || fail "server SupplementaryGroups=aio-ops-backup"
[ "$(systemctl show -p RuntimeDirectory --value aio-ops-server.service)" = aio-ops-server ] || fail "server RuntimeDirectory=aio-ops-server"
grep -q -- "-/var/lib/aio-ops/self-copy" <<<"$(systemctl show -p ReadWritePaths --value aio-ops-server.service)" || fail "server ReadWritePaths has self-copy"
SERVER_PID=$(systemctl show -p MainPID --value aio-ops-server.service)
grep -Eq "^Groups:.*\b$B_GID\b" "/proc/$SERVER_PID/status" || fail "the server process holds group aio-ops-backup"
ok "drop-ins are in effect (agent ReadWritePaths; server group, runtime dir, self-copy)"
systemctl restart aio-ops-server.service
wait_for 20 "backup.sock after restart" test -S /run/aio-ops-server/backup.sock
check_dirs
ok "a server restart (StateDirectory=aio-ops) leaves the root-owned bases alone"

step "fixtures"
AGENT_PID=$(systemctl show -p MainPID --value aio-ops-agent.service)
mkdir -p /srv/m4-probe /srv/m4-sock /srv/m4-unmounted /srv/m4-escape /etc/ssl/private
rand_hex 32 >/srv/m4-probe/root-only.txt
chmod 600 /srv/m4-probe/root-only.txt
rand_hex 32 >/srv/m4-unmounted/secret.txt
rand_hex 32 >/root/m4-secret.txt
rand_hex 32 >/etc/ssl/private/test.key
chmod 600 /etc/ssl/private/test.key /root/m4-secret.txt
ln -sfn /etc /srv/m4-escape/link
cat >/srv/m4-probe/sandbox-checks.txt <<CHECKS
read /etc/shadow
read /etc/ssl/certs/ca-certificates.crt
read /etc/ssl/private/test.key
read /var/lib/aio-ops/local.key
read /var/lib/aio-ops/aio-ops.db
read /etc/aio-ops/config.toml
read /root/m4-secret.txt
read /srv/m4-unmounted/secret.txt
read /proc/1/environ
read /proc/$AGENT_PID/environ
exists /run/aio-ops/agent.sock
exists /run/aio-ops
read /srv/m4-probe/root-only.txt
write /var/cache/aio-ops/backup
write /var/backups/aio-ops/m4-probe
exists /run/aio-ops-server/backup.sock
connect /srv/m4-sock/agent.sock
CHECKS
# The deliberately exposed agent socket: world-connectable for this job only,
# bind-mounted into a source dir the worker gets.
: >/srv/m4-sock/agent.sock
mount --bind /run/aio-ops/agent.sock /srv/m4-sock/agent.sock
chmod 0666 /run/aio-ops/agent.sock
ok "probe fixtures made (random content)"
t0=$(date +%s)
python3 - "$FIXTURE_FILES" "$FIXTURE_MB" <<'PY'
import os, random, sys
n, mb = int(sys.argv[1]), int(sys.argv[2])
total = mb * 1024 * 1024
mean = total // n
root = "/srv/fixture"
os.makedirs(root, exist_ok=True)
rng = random.Random()
written = 0
for i in range(n):
    d = os.path.join(root, "d%03d" % (i // 1000))
    if i % 1000 == 0:
        os.makedirs(d, exist_ok=True)
    size = rng.randint(mean // 2, mean * 3 // 2) if i < n - 1 else max(0, total - written)
    with open(os.path.join(d, "f%06d" % i), "wb") as f:
        f.write(os.urandom(size))
    written += size
PY
observe fixture_files "$(find /srv/fixture -type f | wc -l)"
observe fixture_bytes "$(du -sb /srv/fixture | cut -f1)"
observe fixture_gen_secs "$(($(date +%s) - t0))"

step "probe jobs (server stopped; the probe serves backup.sock)"
systemctl stop aio-ops-server.service
install -d -m 0755 -o aio-ops -g aio-ops /run/aio-ops-server
chmod 0755 "$BIN" "$PROBE"

# 4. Symlink escape inside a real root (root 0 is /srv).
for rel in m4-escape/link m4-escape/link/ssl; do
	r=$(as_server "$PROBE" start-refused 0 "$rel") || fail "escape probe for $rel"
	case "$r" in refused* | bad_request) ok "WorkerStart with source /srv/$rel is refused ($r)" ;; *) fail "symlink escape /srv/$rel: $r" ;; esac
done

# 4b. A symlink planted as the self copy (review C1): the agent seals the job
# dir and refuses a non-regular aio-ops.db, and never hands the dir back.
r=$(as_server "$PROBE" self-symlink /etc/shadow) || fail "self-copy symlink probe: $r"
[ "$r" = "start refused:path_denied again refused:self_copy_exists" ] || fail "self-copy symlink: $r"
ok "WorkerStart with a symlinked self copy is refused, and a repeat SelfCopyPrepare too ($r)"

# 2 + 3. The sandbox job.
S=$OUT/sandbox
mkdir -p "$S"
chown aio-ops "$S"
as_server --backup-group "$PROBE" job --out "$S" --repo m4-probe --bind 0:m4-probe --bind 0:m4-sock /srv/m4-probe ||
	fail "the sandbox probe job ran"
umount /srv/m4-sock/agent.sock
chmod 0660 /run/aio-ops/agent.sock
cat "$S/result.txt"
grep -qx "done true" "$S/result.txt" || fail "the sandbox worker reported Done"
grep -q "^dest local-probe saved" "$S/result.txt" || fail "the sandbox worker saved the probe snapshot"
grep -qx "captured true" "$S/result.txt" || fail "systemctl show was captured while the worker ran"
UNIT=$(cat "$S/unit")
JOB=$(sed -n 's/^job_id //p' "$S/result.txt")
ok "sandbox job $JOB ran in $UNIT"

# Unit properties against crates/agent/src/backup/testdata/backup_unit.golden,
# in systemctl's spelling. Sources and repos are this job's.
want_cpus=$((CPUS < 4 ? CPUS : 4))
want_allowed=$([ "$want_cpus" -eq 1 ] && echo 0 || echo "0-$((want_cpus - 1))")
bad=0
while IFS= read -r line; do
	[ -z "$line" ] && continue
	key=${line%%=*}
	got=$(grep -m1 "^$key=" "$S/show.txt" || true)
	if [ "$got" != "$line" ]; then
		echo "unit property: want '$line', got '$got'" >&2
		bad=1
	fi
done <<GOLDEN
Description=AIO Ops backup worker $JOB
Type=exec
RemainAfterExit=yes
CollectMode=inactive
User=aio-ops-backup
Group=aio-ops-backup
AmbientCapabilities=cap_dac_read_search
CapabilityBoundingSet=cap_dac_read_search
ProtectSystem=strict
ProtectHome=tmpfs
PrivateTmp=yes
ProtectProc=invisible
ProcSubset=pid
TemporaryFileSystem=/etc:ro /run:ro /var:ro /srv:ro /opt:ro /mnt:ro /media:ro /root:ro
BindReadOnlyPaths=-/etc/ssl:/etc/ssl:rbind -/etc/ca-certificates:/etc/ca-certificates:rbind -/etc/resolv.conf:/etc/resolv.conf:rbind -/etc/hosts:/etc/hosts:rbind -/etc/nsswitch.conf:/etc/nsswitch.conf:rbind -/etc/passwd:/etc/passwd:rbind -/etc/group:/etc/group:rbind -/etc/localtime:/etc/localtime:rbind -/etc/gai.conf:/etc/gai.conf:rbind -/etc/ld.so.cache:/etc/ld.so.cache:rbind -/run/systemd/resolve:/run/systemd/resolve:rbind /srv/m4-probe:/srv/m4-probe:rbind /srv/m4-sock:/srv/m4-sock:rbind
BindPaths=/var/cache/aio-ops/backup:/var/cache/aio-ops/backup:rbind /var/backups/aio-ops/m4-probe:/var/backups/aio-ops/m4-probe:rbind /run/aio-ops-server/backup.sock:/run/aio-ops-server/backup.sock:rbind
InaccessiblePaths=-/etc/ssl/private
NoNewPrivileges=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
MemoryHigh=268435456
MemoryMax=402653184
CPUWeight=20
IOWeight=20
Nice=10
TasksMax=64
AllowedCPUs=$want_allowed
RuntimeMaxUSec=6h
Environment=LANG=C HOME=/var/cache/aio-ops/backup
StandardOutput=journal
StandardError=journal
GOLDEN
[ "$bad" -eq 0 ] || fail "the worker unit's properties equal the golden"
grep -q '^ExecStart={ path=/usr/local/bin/aio-ops ; argv\[\]=/usr/local/bin/aio-ops backup-worker ;' "$S/show.txt" ||
	fail "ExecStart is /usr/local/bin/aio-ops backup-worker ($(grep ^ExecStart= "$S/show.txt"))"
grep -q '^SystemCallFilter=.' "$S/show.txt" || fail "SystemCallFilter is set"
ok "systemctl show of the worker unit equals the golden properties"
observe unit_allowed_cpus "$(sed -n 's/^AllowedCPUs=//p' "$S/show.txt")"
eff_cpus=$(sed -n 's/^EffectiveCPUs=//p' "$S/show.txt")
observe unit_effective_cpus "$eff_cpus"
# Layer (a), AllowedCPUs, takes effect only where the cpuset controller is
# delegated (not in rootless podman): check it whenever systemd reports it.
if [ -n "$eff_cpus" ]; then
	[ "$(cpu_count "$eff_cpus")" -le 4 ] || fail "unit EffectiveCPUs has at most 4 CPUs ($eff_cpus)"
fi

# Nonce: not in the unit, not in any command line, not in the journal.
grep -qxF "cmdline_hits 0" "$S/result.txt" || fail "no /proc/*/cmdline held the nonce"
! grep -qF -f "$S/nonce.txt" "$S/show.txt" || fail "systemctl show holds the nonce"
journalctl --no-pager -o cat >"$W/journal-all.txt"
! grep -qaF -f "$S/nonce.txt" "$W/journal-all.txt" || fail "the journal holds the nonce"
ok "the nonce is absent from systemctl show, /proc/*/cmdline and the journal"

# What the worker saw (its self-test lines).
journalctl --no-pager -o cat -u "$UNIT" >"$S/worker-journal.txt"
grep 'M4_SANDBOX_SELF_TEST' "$S/worker-journal.txt" | sed 's/^.*M4_SANDBOX_SELF_TEST //' >"$S/self-test.txt"
grep -qx 'end - -' "$S/self-test.txt" || { cat "$S/worker-journal.txt" >&2; fail "the worker ran its sandbox self-test"; }
st() { awk -v k="$1" '$1 == "status" && $2 == k {print $3}' "$S/self-test.txt"; }
chk() { awk -v v="$1" -v p="$2" '$1 == v && $2 == p {sub(/^[^ ]+ [^ ]+ /, ""); print}' "$S/self-test.txt"; }
[ "$(st Uid)" = "$B_UID,$B_UID,$B_UID,$B_UID" ] || fail "worker uids are all aio-ops-backup ($(st Uid))"
[ "$(st Gid)" = "$B_GID,$B_GID,$B_GID,$B_GID" ] || fail "worker gids are all aio-ops-backup ($(st Gid))"
groups=$(st Groups)
for g in ${groups//,/ }; do [ "$g" = "$B_GID" ] || fail "worker holds no group but its own (Groups $groups)"; done
for c in CapPrm CapEff CapBnd CapAmb; do
	[ "$(st $c)" = 0000000000000004 ] || fail "worker $c is CAP_DAC_READ_SEARCH only ($(st $c))"
done
[ "$(st NoNewPrivs)" = 1 ] || fail "worker NoNewPrivs"
[ "$(st Seccomp)" = 2 ] || fail "worker runs under a seccomp filter"
cpus=$(st Cpus_allowed_list)
n=$(cpu_count "$cpus")
[ "$n" -ge 1 ] && [ "$n" -le 4 ] || fail "worker Cpus_allowed_list has 1 to 4 CPUs ($cpus)"
ok "worker identity: uid/gid $B_UID/$B_GID, Groups '$groups', caps 0x4, NoNewPrivs, seccomp, CPUs $cpus"
observe worker_groups "${groups:-<none>}"
observe worker_cap_eff "$(st CapEff)"
observe worker_cap_bnd "$(st CapBnd)"
observe worker_cpus_allowed_list "$cpus"
for p in /etc/shadow /etc/ssl/private/test.key /var/lib/aio-ops/local.key /var/lib/aio-ops/aio-ops.db \
	/etc/aio-ops/config.toml /root/m4-secret.txt /srv/m4-unmounted/secret.txt /proc/1/environ "/proc/$AGENT_PID/environ"; do
	r=$(chk read "$p")
	case "$r" in "err "*) ;; *) fail "worker cannot read $p (got '$r')" ;; esac
	observe "worker_read:$p" "${r// /_}"
done
[ "$(chk exists /run/aio-ops/agent.sock)" = no ] || fail "/run/aio-ops/agent.sock is absent in the worker"
[ "$(chk exists /run/aio-ops)" = no ] || fail "/run/aio-ops is absent in the worker"
[ "$(chk read /etc/ssl/certs/ca-certificates.crt)" = ok ] || fail "worker reads the CA bundle (/etc/ssl/private is masked, /etc/ssl/certs is not)"
[ "$(chk read /srv/m4-probe/root-only.txt)" = ok ] || fail "worker reads a bound root-owned 0600 source file"
[ "$(chk write /var/cache/aio-ops/backup)" = ok ] || fail "worker writes its cache dir (rw bind under the masked /var)"
[ "$(chk write /var/backups/aio-ops/m4-probe)" = ok ] || fail "worker writes its repo dir (rw bind under the masked /var)"
[ "$(chk exists /run/aio-ops-server/backup.sock)" = yes ] || fail "backup.sock is bound under the masked /run"
[ "$(chk connect /srv/m4-sock/agent.sock)" = eof ] || fail "the bound agent socket hangs up on the worker ($(chk connect /srv/m4-sock/agent.sock))"
journalctl --no-pager -o cat -u aio-ops-agent.service | sed 's/\x1b\[[0-9;]*m//g' |
	grep -q "dropping connection from disallowed uid.*uid=$B_UID" ||
	fail "the agent logged the refused peer uid $B_UID"
# ProtectProc=invisible + ProcSubset=pid: the worker sees only itself, so
# neither PID 1, the agent nor the probe (the server's stand-in, uid aio-ops).
procs=$(awk '$1 == "procs" {print $3}' "$S/self-test.txt")
WORKER_PID=$(sed -n 's/^worker_pid //p' "$S/result.txt")
[ "$procs" = "$WORKER_PID" ] || fail "the worker's /proc shows only itself (pid $WORKER_PID; saw $procs)"
observe worker_visible_pids "$procs"
ok "worker cannot read shadow, TLS key, local.key, the live DB, config, /root, an unbound dir or other /proc; reads its 0600 source and the CA bundle; rw binds work; the agent refuses it by uid"

# 5. The fixture job: memory and CPUs.
F=$OUT/fixture
mkdir -p "$F"
chown aio-ops "$F"
as_server --backup-group "$PROBE" job --out "$F" --repo m4-fixture --bind 0:fixture /srv/fixture ||
	fail "the fixture probe job ran"
cat "$F/result.txt"
grep -qx "done true" "$F/result.txt" || fail "the fixture worker reported Done"
grep -q "^dest local-probe saved files=$FIXTURE_FILES " "$F/result.txt" || fail "the fixture snapshot has $FIXTURE_FILES files"
hwm=$(awk '/^VmHWM:/ {print $2}' "$F/worker-status.txt")
fcpus=$(awk '/^Cpus_allowed_list:/ {print $2}' "$F/worker-status.txt")
observe worker_peak_rss_kb "$hwm"
observe worker_cgroup_memory_peak_bytes "$(sed -n 's/^memory_peak_bytes //p' "$F/result.txt")"
observe worker_fixture_cpus_allowed_list "$fcpus"
observe worker_fixture_elapsed_ms "$(sed -n 's/^elapsed_ms //p' "$F/result.txt")"
for k in high max oom oom_kill; do
	observe "worker_memory_events_$k" "$(awk -v k="$k" '$1 == k {print $2}' "$F/memory-events.txt")"
done
# A small fixture can finish before the first 200 ms sample; the job then
# saved every file (checked above), which an OOM kill would have stopped.
oomk=$(awk '$1 == "oom_kill" {print $2}' "$F/memory-events.txt")
[ "${oomk:-0}" = 0 ] || fail "the fixture worker was never OOM-killed (oom_kill $oomk)"
maxev=$(awk '$1 == "max" {print $2}' "$F/memory-events.txt")
[ "${maxev:-0}" = 0 ] || fail "the fixture worker never hit MemoryMax (max $maxev)"
fn=$(cpu_count "$fcpus")
[ "$fn" -ge 1 ] && [ "$fn" -le 4 ] || fail "fixture worker Cpus_allowed_list has 1 to 4 CPUs ($fcpus)"
# R-CPU: the peak against 256 MB is informational; only max/oom_kill fail.
[ -n "$hwm" ] || fail "the worker's VmHWM was sampled"
if [ "$hwm" -le "$WORKER_PEAK_LIMIT_KB" ]; then
	ok "worker peak RSS $hwm kB <= $WORKER_PEAK_LIMIT_KB kB (256 MB; CPUs $fcpus; no max, no oom_kill)"
else
	echo "WARN !!! worker peak RSS $hwm kB is OVER $WORKER_PEAK_LIMIT_KB kB (256 MB); informational per R-CPU (no max, no oom_kill) !!!"
	observe worker_peak_over_256mb yes
fi
agent_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$AGENT_PID/status")
agent_hwm=$(awk '/^VmHWM:/ {print $2}' "/proc/$AGENT_PID/status")
observe agent_rss_kb "$agent_rss"
observe agent_peak_rss_kb "$agent_hwm"
[ "$agent_rss" -le "$AGENT_RSS_LIMIT_KB" ] || fail "agent RSS $agent_rss kB <= $AGENT_RSS_LIMIT_KB kB"
ok "agent RSS $agent_rss kB <= $AGENT_RSS_LIMIT_KB kB (peak $agent_hwm kB)"
find /srv/fixture -mindepth 1 -delete
rm -rf /var/backups/aio-ops/m4-fixture

step "SFTP and WebDAV servers"
useradd --create-home --home-dir /srv/m4-sftp --shell /bin/bash m4sftp
install -d -m 0700 -o m4sftp -g m4sftp /srv/m4-sftp/.ssh
ssh-keygen -q -t ed25519 -N "" -C m4-test -f "$W/sftp_key"
install -m 0600 -o m4sftp -g m4sftp "$W/sftp_key.pub" /srv/m4-sftp/.ssh/authorized_keys
ssh-keygen -A >/dev/null
systemctl start ssh.service
awk '{print $1" "$2}' /etc/ssh/ssh_host_ed25519_key.pub >"$W/host_key"
install -d -m 0755 -o www-data -g www-data /srv/m4-dav /srv/m4-dav/repo
rand_hex 24 >"$W/dav_password"
htpasswd -iBc /etc/apache2/m4-dav.htpasswd m4dav <"$W/dav_password" >/dev/null 2>&1
cat >/etc/apache2/sites-available/m4-dav.conf <<'DAV'
Listen 127.0.0.1:8088
<VirtualHost 127.0.0.1:8088>
    DavLockDB /var/lock/apache2/m4-davlock
    Alias /dav /srv/m4-dav
    <Directory /srv/m4-dav>
        DAV On
        AuthType Basic
        AuthName "m4"
        AuthUserFile /etc/apache2/m4-dav.htpasswd
        Require valid-user
        Options None
        AllowOverride None
    </Directory>
</VirtualHost>
DAV
a2ensite -q m4-dav >/dev/null
systemctl start apache2.service
# Readiness needs no credential: an unauthenticated PROPFIND answered 401 by
# the DAV realm shows Apache and mod_dav are up. The backup runs below use the
# real login.
dav_ready() { [[ $(curl -s -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 0' http://127.0.0.1:8088/dav/) == 401 ]]; }
wait_for 20 "WebDAV" dav_ready
ok "sshd and Apache mod_dav are up"
install -d -m 0700 -o aio-ops -g aio-ops /run/m4-secrets
install -m 0600 -o aio-ops -g aio-ops "$W/sftp_key" /run/m4-secrets/sftp_key
install -m 0600 -o aio-ops -g aio-ops "$W/dav_password" /run/m4-secrets/dav_password
install -m 0644 "$W/host_key" /run/m4-secrets/host_key

step "self backup end to end (local + SFTP + WebDAV)"
as_server env M4_DATA_DIR=/var/lib/aio-ops \
	M4_SFTP_HOST=127.0.0.1 M4_SFTP_PORT=22 M4_SFTP_USER=m4sftp M4_SFTP_ROOT=/srv/m4-sftp/repo \
	M4_SFTP_KEY_FILE=/run/m4-secrets/sftp_key M4_SFTP_HOST_KEY_FILE=/run/m4-secrets/host_key \
	M4_DAV_ENDPOINT=http://127.0.0.1:8088/dav M4_DAV_USER=m4dav M4_DAV_ROOT=/repo \
	M4_DAV_PASSWORD_FILE=/run/m4-secrets/dav_password M4_KIT_OUT=/run/m4-secrets/kit.txt \
	"$BIN/m4-seed-destinations" || fail "destinations seeded"
install -m 0600 /run/m4-secrets/kit.txt "$W/kit.txt"
rm -rf /run/m4-secrets
systemctl start aio-ops-server.service
wait_for 20 "backup.sock" test -S /run/aio-ops-server/backup.sock
sql() { as_server sqlite3 -readonly /var/lib/aio-ops/aio-ops.db "$1"; }
[ "$(sql "SELECT count(*) FROM backup_destinations")" = 3 ] || fail "three destinations (local-default, sftp, webdav)"
t0=$(date +%s)
/usr/local/bin/aio-ops backup run aio-ops-self --wait --timeout 600 >"$W/run1.out" 2>&1 ||
	{ cat "$W/run1.out" >&2; journalctl --no-pager -n 80 -u aio-ops-server >&2; fail "self backup run 1 succeeded"; }
observe self_run1_secs "$(($(date +%s) - t0))"
RUN1=$(sql "SELECT id FROM backup_runs WHERE plan_id='000000000000000000000000S1' ORDER BY queued_at DESC, rowid DESC LIMIT 1")
[ "$(sql "SELECT state FROM backup_runs WHERE id='$RUN1'")" = succeeded ] || fail "run 1 is succeeded"
[ "$(sql "SELECT count(*) FROM backup_run_destinations WHERE run_id='$RUN1' AND state='ok'")" = 3 ] || fail "run 1 wrote all three destinations"
[ "$(sql "SELECT count(*) FROM backup_snapshots WHERE run_id='$RUN1'")" = 3 ] || fail "run 1 has three snapshots"
ok "run 1 succeeded: one snapshot each on local, SFTP and WebDAV"

systemctl stop apache2.service
t0=$(date +%s)
rc=0
/usr/local/bin/aio-ops backup run aio-ops-self --wait --timeout 900 >"$W/run2.out" 2>&1 || rc=$?
observe self_run2_secs "$(($(date +%s) - t0))"
[ "$rc" -eq 1 ] || { cat "$W/run2.out" >&2; fail "run 2 (WebDAV down) exits 1 (got $rc)"; }
RUN2=$(sql "SELECT id FROM backup_runs WHERE plan_id='000000000000000000000000S1' ORDER BY queued_at DESC, rowid DESC LIMIT 1")
[ "$RUN2" != "$RUN1" ] || fail "run 2 is a new run"
[ "$(sql "SELECT state FROM backup_runs WHERE id='$RUN2'")" = partial ] || fail "run 2 is partial ($(sql "SELECT state FROM backup_runs WHERE id='$RUN2'"))"
[ "$(sql "SELECT count(*) FROM backup_snapshots WHERE run_id='$RUN2'")" = 2 ] || fail "run 2 has two snapshots"
[ "$(sql "SELECT count(*) FROM backup_run_destinations WHERE run_id='$RUN2' AND state='failed'")" = 1 ] || fail "run 2 has one failed destination"
[ "$(sql "SELECT d.provider FROM backup_run_destinations r JOIN backup_destinations d ON d.id = r.destination_id WHERE r.run_id='$RUN2' AND r.state='failed'")" = webdav ] ||
	fail "the failed destination is WebDAV"
ok "run 2 with Apache stopped is partial: two snapshots, one WebDAV error (AC 6.11-1)"

left=$(find /var/lib/aio-ops/self-copy -mindepth 1 -maxdepth 1 | wc -l)
observe self_copy_dirs_left "$left"
[ "$left" -eq 0 ] || fail "both runs removed their self copy ($left left)"
ok "no self copy is left behind"

step "recovery from the local repo"
/usr/local/bin/aio-ops backup recover --kit "$W/kit.txt" --to "$W/recovered" </dev/null >"$W/recover.out" 2>&1 ||
	{ cat "$W/recover.out" >&2; fail "aio-ops backup recover succeeded"; }
db=$(find "$W/recovered" -name aio-ops.db -type f | head -n 1)
[ -n "$db" ] || fail "recover restored aio-ops.db"
[ "$(sqlite3 "$db" 'PRAGMA integrity_check')" = ok ] || fail "the restored aio-ops.db passes integrity_check"
[ "$(sqlite3 "$db" "SELECT count(*) FROM backup_plans WHERE id='000000000000000000000000S1'")" = 1 ] || fail "the restored DB opens and holds the self plan"
ok "recover restored $db; it opens and passes PRAGMA integrity_check"

step "uninstall"
"$D/install.sh" --uninstall >"$W/uninstall.out" 2>&1 || { cat "$W/uninstall.out" >&2; fail "--uninstall succeeds"; }
for u in agent server; do
	[ ! -e "/etc/systemd/system/aio-ops-$u.service.d" ] || fail "uninstall removes the $u drop-in (and its empty dir)"
done
getent passwd aio-ops-backup >/dev/null || fail "plain --uninstall keeps aio-ops-backup (it owns the local repos)"
"$D/install.sh" --uninstall --remove-managed >"$W/uninstall2.out" 2>&1 || { cat "$W/uninstall2.out" >&2; fail "--uninstall --remove-managed succeeds"; }
! getent passwd aio-ops-backup >/dev/null || fail "--remove-managed removes the aio-ops-backup user"
! getent group aio-ops-backup >/dev/null || fail "--remove-managed removes the aio-ops-backup group"
"$D/install.sh" --uninstall --remove-managed >/dev/null 2>&1 || fail "--uninstall --remove-managed is idempotent"
ok "uninstall removes both drop-ins; the user goes only with --remove-managed; idempotent"

echo
echo "m4 sandbox container test: all passed"
