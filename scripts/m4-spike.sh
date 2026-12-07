#!/usr/bin/env bash
# M4a engine go/no-go harness (ADR 0010): rustic_core 0.14 + our opendal
# 0.59.5 backend, checked against upstream restic 0.17.
#
# Usage: scripts/m4-spike.sh <step>...
#   up        start the test S3 server (deploy/test/m4/spike/compose.yaml)
#   fixture   generate the >= 1 GiB unique / 200 k-file fixture (once)
#   test      G1 + G4 + G7: spike tests on the fixture, fs and S3, under
#             /usr/bin/time -v (one test per process)
#   interop   G2: restic reads, checks and restores our fs and S3 repos;
#             we read, check and restore a repo restic wrote
#   remote    SFTP + WebDAV small round trips (follow-up to G8)
#   size      G3: aio-ops musl release size; set M4_SPIKE_BEFORE / _AFTER
#             to binaries, or it builds the current tree and prints its size
#   deny      G5: cargo deny check (frozen deny.toml)
#   tree      G6 + G8: TLS graph and the engine build
#   down      remove containers, volume, network and scratch data
#   all       up fixture tree deny test interop down
#
# Scratch lives under M4_SPIKE_SCRATCH (default /data/v2k-ops-m4a-scratch).
# Secrets (repo password, S3 keys) are generated at run time into files in
# the run dir; none is a literal here or passed in argv.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
COMPOSE_FILE=$ROOT/deploy/test/m4/spike/compose.yaml
SCRATCH=${M4_SPIKE_SCRATCH:-/data/v2k-ops-m4a-scratch}
RUN=$SCRATCH/run
FIXTURE=${M4_SPIKE_FIXTURE:-$SCRATCH/fixture}
FILES=${M4_SPIKE_FILES:-200000}
BIG_MB=${M4_SPIKE_BIG_MB:-600}
SMALL_MAX=${M4_SPIKE_SMALL_MAX:-5200}
S3_PORT=${M4_SPIKE_S3_PORT:-39333}
BUCKET=aio-m4a-spike
export M4_SPIKE_DIR=$RUN M4_SPIKE_FIXTURE=$FIXTURE M4_SPIKE_S3_PORT=$S3_PORT

log() { printf '== %s\n' "$*"; }
compose() { podman compose -f "$COMPOSE_FILE" "$@"; }
# restic restores owners, so its output may belong to a mapped sub-uid.
prm() { podman unshare rm -rf "$@"; }
rand() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

secrets() {
  mkdir -p "$RUN/s3-config"
  chmod 700 "$RUN"
  [[ -s $RUN/password ]] || { rand 24 > "$RUN/password"; chmod 600 "$RUN/password"; }
  if [[ ! -s $RUN/s3-creds ]]; then
    local id secret
    id=spike$(rand 8); secret=$(rand 20)
    printf '%s\n%s\n' "$id" "$secret" > "$RUN/s3-creds"
    printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' "$id" "$secret" \
      > "$RUN/aws-credentials"
    printf '{"identities":[{"name":"spike","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Admin","Read","Write","List","Tagging"]}]}\n' \
      "$id" "$secret" > "$RUN/s3-config/s3.json"
    chmod 600 "$RUN/s3-creds" "$RUN/aws-credentials"
    chmod 644 "$RUN/s3-config/s3.json"
  fi
}

up() {
  secrets
  mkdir -p "$FIXTURE"
  compose up -d s3
  local ok=
  for _ in $(seq 60); do
    curl -s -o /dev/null "http://127.0.0.1:$S3_PORT/" && { ok=1; break; }
    sleep 1
  done
  [[ -n $ok ]] || { echo "m4-spike: s3 did not start" >&2; exit 1; }
  # restic creates a missing bucket on init; our engine expects it to exist.
  restic -r "s3:http://s3:8333/$BUCKET/probe" init >/dev/null 2>&1 \
    || restic -r "s3:http://s3:8333/$BUCKET/probe" cat config >/dev/null
  log "s3 ready on :$S3_PORT, bucket $BUCKET"
}

fixture() {
  if [[ -f $FIXTURE/.complete ]]; then log "fixture exists: $FIXTURE"; return; fi
  rm -rf "$FIXTURE"; mkdir -p "$FIXTURE"
  log "generating $FILES files (+10 x $((BIG_MB / 10)) MB) into $FIXTURE"
  python3 -I - "$FIXTURE" "$FILES" "$BIG_MB" "$SMALL_MAX" <<'PY'
import os, random, sys
root, files, big_mb, small_max = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
# Every byte comes fresh from os.urandom, so no chunk repeats and dedup
# cannot shrink the backup below the fixture size. Sizes are seeded.
rnd = random.Random(4)
total = 0
d = os.path.join(root, "big")
os.makedirs(d, exist_ok=True)
for i in range(10):
    with open(os.path.join(d, f"blob{i}.bin"), "wb") as f:
        left = big_mb // 10 << 20
        while left:
            n = min(left, 8 << 20)
            f.write(os.urandom(n)); left -= n; total += n
for i in range(files - 10):
    d = os.path.join(root, f"d{i % 200:03d}", f"e{(i // 200) % 10}")
    if i < 2000:
        os.makedirs(d, exist_ok=True)
    n = rnd.randrange(0, small_max)
    with open(os.path.join(d, f"f{i}.dat"), "wb") as f:
        f.write(os.urandom(n)); total += n
if total < 1 << 30:
    sys.exit(f"fixture too small: {total} unique bytes < 1 GiB")
PY
  touch "$FIXTURE/.complete"
  log "fixture: $(find "$FIXTURE" -type f | wc -l) files, $(du -sb "$FIXTURE" | cut -f1) bytes"
}

test_bin() {
  # The shipped binary is static musl, so measure a musl build (musl malloc
  # differs a lot from glibc's per-thread arenas). Optimised, not fat-LTO.
  CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  CARGO_PROFILE_RELEASE_OPT_LEVEL=3 \
    cargo zigbuild --release --locked --target x86_64-unknown-linux-musl \
      -p aio-ops-backup-engine --tests --message-format=json 2>/dev/null \
    | jq -r 'select(.reason == "compiler-artifact" and .target.name == "spike" and .executable != null) | .executable' \
    | tail -1
}

# A VPS has a few vCPUs; rustic_core sizes its thread pools from
# available_parallelism, so the worker unit caps CPUs (ADR 0010).
CPUS=${M4_SPIKE_CPUS:-0-3}

run_one() { # name, extra env...
  local name=$1; shift
  log "test $name (cpus $CPUS) $*"
  env "$@" /usr/bin/time -v -o "$RUN/$name.time" taskset -c "$CPUS" \
    "$BIN" "$name" --exact --test-threads=1 --nocapture
  printf '%s [%s] peak RSS: %s kB, wall: %s\n' "$name" "$(printf '%s ' "$@" | grep -o 'M4_SPIKE_ONLY=[a-z]*' || true)" \
    "$(awk -F': ' '/Maximum resident/ {print $2}' "$RUN/$name.time")" \
    "$(awk -F': ' '/Elapsed \(wall/ {print $2}' "$RUN/$name.time")" | tee -a "$RUN/summary"
}

test_() {
  secrets
  BIN=$(test_bin)
  [[ -x $BIN ]] || { echo "m4-spike: test binary not built" >&2; exit 1; }
  local common=(M4_SPIKE_SCRATCH="$RUN/tmp" M4_SPIKE_PASSWORD_FILE="$RUN/password")
  mkdir -p "$RUN/tmp"
  for t in unchanged_tree_not_saved forget_custom_policy key_add_then_remove_old file_source_not_stdin; do
    run_one "$t" "${common[@]}"
  done
  rm -rf "$RUN/repo-fs"
  # G4: one worker operation per process, as the worker runs them.
  for op in backup check restore; do
    run_one roundtrip_fs "${common[@]}" M4_SPIKE_FIXTURE="$FIXTURE" \
      M4_SPIKE_KEEP_FS_REPO="$RUN/repo-fs" M4_SPIKE_ONLY=$op
  done
  # G1: the whole round trip in one process (fs repo kept for interop).
  rm -rf "$RUN/repo-fs"
  run_one roundtrip_fs "${common[@]}" M4_SPIKE_FIXTURE="$FIXTURE" M4_SPIKE_KEEP_FS_REPO="$RUN/repo-fs"
  run_one roundtrip_s3 "${common[@]}" M4_SPIKE_FIXTURE="$FIXTURE" \
    M4_SPIKE_S3="http://127.0.0.1:$S3_PORT" M4_SPIKE_S3_BUCKET=$BUCKET \
    M4_SPIKE_S3_ROOT=/ours M4_SPIKE_S3_CREDS_FILE="$RUN/s3-creds"
}

restic() { compose run --rm -T restic "$@"; }

# Our backup records SELinux labels (security.selinux xattrs), which restic in
# a rootless container may not set back; restic 0.17 has no --exclude-xattr.
# Accept a non-zero exit only if every reported error is that xattr.
restic_restore() { # repo, target
  local out rc=0 ignored total
  out=$(restic -r "$1" restore latest --target "$2" 2>&1) || rc=$?
  printf '%s\n' "$out"
  [[ $rc -eq 0 ]] && return
  ignored=$(grep -c 'ignoring error' <<<"$out" || true)
  total=$(sed -n 's/^Fatal: There were \([0-9]*\) errors$/\1/p' <<<"$out")
  if [[ $ignored -eq 0 || $ignored != "$total" ]] \
    || grep 'ignoring error' <<<"$out" | grep -qv 'security.selinux: permission denied'; then
    echo "m4-spike: restic restore failed (exit $rc)" >&2; return 1
  fi
  log "restic restore: only security.selinux xattr errors ($ignored)"
}

interop() {
  secrets
  local s3="s3:http://s3:8333/$BUCKET"
  # Snapshots store the host path of the fixture; restore lands under it.
  local rel=${FIXTURE#/}
  log "G2a: restic reads our fs repo"
  restic -r /work/repo-fs snapshots
  restic -r /work/repo-fs check --read-data
  prm "$RUN/restic-restore-fs"
  restic_restore /work/repo-fs /work/restic-restore-fs
  diff -r --no-dereference "$FIXTURE" "$RUN/restic-restore-fs/$rel" \
    || { echo "m4-spike: G2a restore differs" >&2; exit 1; }
  log "G2a fs: identical"

  log "G2b: restic reads our S3 repo"
  restic -r "$s3/ours" snapshots
  restic -r "$s3/ours" check --read-data
  prm "$RUN/restic-restore-s3"
  restic_restore "$s3/ours" /work/restic-restore-s3
  diff -r --no-dereference "$FIXTURE" "$RUN/restic-restore-s3/$rel" \
    || { echo "m4-spike: G2b restore differs" >&2; exit 1; }
  log "G2b s3: identical"
  prm "$RUN/restic-restore-fs" "$RUN/restic-restore-s3"

  log "G2c: we read a repo restic wrote"
  prm "$RUN/restic-repo"
  restic -r /work/restic-repo init
  restic -r /work/restic-repo backup /src --host restic
  BIN=${BIN:-$(test_bin)}
  mkdir -p "$RUN/tmp"
  run_one read_restic_repo M4_SPIKE_SCRATCH="$RUN/tmp" M4_SPIKE_PASSWORD_FILE="$RUN/password" \
    M4_SPIKE_RESTIC_REPO="$RUN/restic-repo" M4_SPIKE_RESTIC_SOURCE="$FIXTURE"
}

remote() {
  secrets
  local sport=${M4_SPIKE_SFTP_PORT:-39322} dport=${M4_SPIKE_DAV_PORT:-39380} home=$RUN/sshhome
  [[ -s $RUN/sftp-key ]] || ssh-keygen -q -t ed25519 -N '' -C aio-m4a-spike -f "$RUN/sftp-key"
  chmod 644 "$RUN/sftp-key.pub"
  mkdir -p "$RUN/dav-config"
  if [[ ! -s $RUN/dav-pass ]]; then
    rand 16 > "$RUN/dav-pass"; chmod 600 "$RUN/dav-pass"
    printf 'spike:{SHA}%s\n' "$(tr -d '\n' < "$RUN/dav-pass" | openssl dgst -sha1 -binary | base64)" \
      > "$RUN/dav-config/htpasswd"
    chmod 644 "$RUN/dav-config/htpasswd"
  fi
  compose --profile remote up -d sftp webdav
  # opendal's sftp cannot name a known_hosts file, and ssh reads ~/.ssh from
  # the passwd entry, not $HOME. A PATH shim adds UserKnownHostsFile; checking
  # stays strict.
  mkdir -p "$home/.ssh" "$home/bin"; chmod 700 "$home/.ssh"
  printf '#!/bin/sh\nexec %s -o UserKnownHostsFile=%s "$@"\n' "$(command -v ssh)" "$home/.ssh/known_hosts" \
    > "$home/bin/ssh"
  chmod 755 "$home/bin/ssh"
  local ok=
  for _ in $(seq 30); do
    ssh-keyscan -p "$sport" -t ed25519 127.0.0.1 > "$home/.ssh/known_hosts" 2>/dev/null \
      && [[ -s $home/.ssh/known_hosts ]] && { ok=1; break; }
    sleep 1
  done
  [[ -n $ok ]] || { echo "m4-spike: sftp did not start" >&2; exit 1; }
  BIN=${BIN:-$(test_bin)}
  mkdir -p "$RUN/tmp"
  # Small built-in fixture: the G1 tree over SFTP exceeds sshd MaxStartups
  # (opendal pools up to 64 ssh connections); see the task-1 report.
  unset M4_SPIKE_FIXTURE
  run_one roundtrip_sftp M4_SPIKE_SCRATCH="$RUN/tmp" M4_SPIKE_PASSWORD_FILE="$RUN/password" \
    PATH="$home/bin:$PATH" M4_SPIKE_SFTP="ssh://spike@127.0.0.1:$sport" M4_SPIKE_SFTP_KEY="$RUN/sftp-key"
  run_one roundtrip_webdav M4_SPIKE_SCRATCH="$RUN/tmp" M4_SPIKE_PASSWORD_FILE="$RUN/password" \
    M4_SPIKE_WEBDAV="http://127.0.0.1:$dport" M4_SPIKE_WEBDAV_PASS_FILE="$RUN/dav-pass"
}

size() {
  if [[ -n ${M4_SPIKE_BEFORE:-} && -n ${M4_SPIKE_AFTER:-} ]]; then
    local b a
    b=$(stat -c %s "$M4_SPIKE_BEFORE"); a=$(stat -c %s "$M4_SPIKE_AFTER")
    printf 'G3 before %d B, after %d B, delta %d B (%.2f MiB), budget 9 MB delta / 40 MB total\n' \
      "$b" "$a" $((a - b)) "$(echo "($a - $b) / 1048576" | bc -l)" | tee -a "$RUN/summary"
    return
  fi
  AIO_OPS_REQUIRE_UI=1 cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p aio-ops
  stat -c '%s %n' "${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/aio-ops"
}

deny() {
  if ! cargo deny check; then
    echo "G5: cargo deny reported findings (see above)" >&2
    return 1
  fi
}

tree() {
  cargo build --locked -p aio-ops-backup-engine
  cargo tree -e features -p aio-ops-backup-engine > "$SCRATCH/tree-features.txt"
  local bad=0 c out rc lst
  for c in rustic_backend aws-lc-rs aws-lc-sys openssl-sys native-tls; do
    # cargo tree -i exits 101 with "did not match any packages" when the
    # crate is not in the lock; any other failure is a real error.
    rc=0
    out=$(cargo tree --locked -i "$c" 2>&1) || rc=$?
    if [[ $rc -eq 0 ]]; then
      echo "G6: $c PRESENT" >&2; bad=1
    elif grep -q 'did not match any packages' <<<"$out"; then
      echo "G6: $c absent"
    else
      printf '%s\n' "$out" >&2; echo "G6: cargo tree failed for $c" >&2; return 1
    fi
  done
  [[ $bad -eq 0 ]] || return 1
  lst=$(cargo tree --locked -p aio-ops-backup-engine -e normal --prefix none)
  for c in rustls reqwest ring; do
    echo "G6: $c versions: $(awk -v c="$c" '$1 == c {print $2}' <<<"$lst" | sort -u | tr '\n' ' ')"
  done
}

down() {
  compose --profile tools --profile remote down -v --remove-orphans || true
  podman volume rm -f aio-m4a-spike-s3data >/dev/null 2>&1 || true
  podman network rm -f aio-m4a-spike-net >/dev/null 2>&1 || true
  if [[ -z ${M4_SPIKE_KEEP_SCRATCH:-} ]]; then
    prm "$RUN" "$FIXTURE"
  fi
}

[[ $# -gt 0 ]] || { sed -n '2,24p' "$0"; exit 2; }
for step in "$@"; do
  case $step in
    up) up ;;
    fixture) fixture ;;
    test) test_ ;;
    interop) interop ;;
    remote) remote ;;
    size) size ;;
    deny) deny ;;
    tree) tree ;;
    down) down ;;
    all) up; fixture; tree; deny; test_; interop; down ;;
    *) echo "m4-spike: unknown step $step" >&2; exit 2 ;;
  esac
done
