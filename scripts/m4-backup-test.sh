#!/usr/bin/env bash
# M4 sandbox container test (`make m4-backup-test`). Builds the musl aio-ops
# with the worker's m4-sandbox-test feature (into its own target dir,
# $CARGO_TARGET_DIR/m4-sandbox, never over a release binary) and the two test examples
# (crates/backup/examples/m4-agent-probe.rs, m4-seed-destinations.rs), builds
# the Ubuntu 24.04 image of deploy/test/m4/Dockerfile, starts it with systemd
# as PID 1 and runs deploy/test/m4/run.sh in it.
#
# Env: M4_CONTAINER (podman|docker; default podman if present, else docker),
#      M4_BACKUP_SCRATCH (default /data/v2k-ops-m4a-scratch/backup-test if
#        /data/v2k-ops-m4a-scratch exists, else a fresh temp dir): holds the
#        build context, the fixture and the logs (out/);
#      M4_FIXTURE_FILES (200000), M4_FIXTURE_MB (1024): the memory fixture;
#      M4_SKIP_BUILD=1 reuses the last build; M4_KEEP=1 keeps the container;
#      M4_SANDBOX_TARGET_DIR (default $CARGO_TARGET_DIR/m4-sandbox);
#      M4_DOCKER_CGROUPNS (host|private, docker only; default host).
# The image is kept as a build cache (remove: $CT rmi aio-m4a-backup-test).
# The container and image are named aio-m4a-backup-test; the container is
# removed on exit unless M4_KEEP=1.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
NAME=aio-m4a-backup-test
TARGET=x86_64-unknown-linux-musl
# Its own target dir: the feature build must never land on the release
# binary other targets (agent-test, budgets, e2e, strings checks) read.
SANDBOX_TARGET_DIR=${M4_SANDBOX_TARGET_DIR:-${CARGO_TARGET_DIR:-$PWD/target}/m4-sandbox}
TDIR=$SANDBOX_TARGET_DIR/$TARGET/release

if [[ -n ${M4_CONTAINER:-} ]]; then
  CT=$M4_CONTAINER
elif command -v podman >/dev/null; then
  CT=podman
else
  CT=docker
fi
command -v "$CT" >/dev/null || { echo "m4-backup-test: $CT not found" >&2; exit 2; }

if [[ -n ${M4_BACKUP_SCRATCH:-} ]]; then
  SCRATCH=$M4_BACKUP_SCRATCH
elif [[ -d /data/v2k-ops-m4a-scratch ]]; then
  SCRATCH=/data/v2k-ops-m4a-scratch/backup-test
else
  SCRATCH=$(mktemp -d)
fi
CTX=$SCRATCH/ctx
OUT=$SCRATCH/out
DATA=$SCRATCH/data

log() { printf '== %s\n' "$*"; }
rm_tree() { rm -rf "$1" 2>/dev/null || { [[ $CT == podman ]] && podman unshare rm -rf "$1"; } || true; }

if [[ -z ${M4_SKIP_BUILD:-} ]]; then
  log "building aio-ops (musl, m4-sandbox-test) and the test examples"
  cargo zigbuild --locked --release --target "$TARGET" --target-dir "$SANDBOX_TARGET_DIR" \
    -p aio-ops -p aio-ops-backup-worker \
    --features aio-ops-backup-worker/m4-sandbox-test
  cargo zigbuild --locked --release --target "$TARGET" --target-dir "$SANDBOX_TARGET_DIR" -p aio-ops-backup \
    --example m4-agent-probe --example m4-seed-destinations
fi
# The feature must have reached the binary the agent runs as the worker.
mkdir -p "$SCRATCH"
strings "$TDIR/aio-ops" >"$SCRATCH/strings.txt"
grep -q M4_SANDBOX_SELF_TEST "$SCRATCH/strings.txt" || { echo "m4-backup-test: $TDIR/aio-ops lacks the sandbox self-test" >&2; exit 2; }
rm -f "$SCRATCH/strings.txt"

rm_tree "$CTX"
rm_tree "$OUT"
rm_tree "$DATA"
mkdir -p "$CTX/deploy/test/m4" "$OUT" "$DATA/fixture" "$DATA/backups"
cp "$TDIR/aio-ops" "$TDIR/examples/m4-agent-probe" "$TDIR/examples/m4-seed-destinations" "$CTX/"
cp -r deploy/systemd deploy/config.example.toml deploy/install.sh "$CTX/deploy/"
cp deploy/test/m4/run.sh "$CTX/deploy/test/m4/"

cleanup() {
  local rc=$?
  set +e
  if [[ -z ${M4_KEEP:-} ]]; then
    # Files the container made belong to its users: remove them from inside.
    "$CT" exec "$NAME" sh -c 'rm -rf /srv/fixture/* /var/backups/aio-ops/*' >/dev/null 2>&1
    "$CT" rm -f "$NAME" >/dev/null 2>&1
    rm_tree "$DATA"
    rm_tree "$CTX"
  else
    echo "m4-backup-test: kept container $NAME (remove: $CT rm -f $NAME)"
  fi
  [[ $rc -eq 0 ]] || echo "m4-backup-test: FAILED (exit $rc); logs in $OUT" >&2
  exit "$rc"
}
trap cleanup EXIT

log "building the image"
"$CT" build -q -t "$NAME" -f deploy/test/m4/Dockerfile "$CTX" >/dev/null

"$CT" rm -f "$NAME" >/dev/null 2>&1 || true
log "starting $NAME with systemd as PID 1 ($CT)"
VOLS=(-v "$DATA/fixture:/srv/fixture:Z" -v "$DATA/backups:/var/backups/aio-ops:Z" -v "$OUT:/m4-out:Z")
if [[ $CT == podman ]]; then
  "$CT" run -d --name "$NAME" --systemd=always --privileged "${VOLS[@]}" "$NAME" >/dev/null
else
  # The usual systemd-in-docker recipe on a cgroup v2 host (GitHub's
  # ubuntu-24.04 runners): privileged, the host cgroup namespace and
  # /sys/fs/cgroup rw, so systemd can delegate memory/cpu to the worker
  # units. M4_DOCKER_CGROUPNS=private is the alternative (what kind uses).
  cgns=${M4_DOCKER_CGROUPNS:-host}
  cg=()
  [[ $cgns == host ]] && cg=(-v /sys/fs/cgroup:/sys/fs/cgroup:rw)
  "$CT" run -d --name "$NAME" --privileged --cgroupns="$cgns" "${cg[@]}" \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "${VOLS[@]}" "$NAME" >/dev/null
fi

log "running deploy/test/m4/run.sh"
t0=$(date +%s)
"$CT" exec \
  -e M4_FIXTURE_FILES="${M4_FIXTURE_FILES:-200000}" \
  -e M4_FIXTURE_MB="${M4_FIXTURE_MB:-1024}" \
  "$NAME" bash /opt/aio-ops-test/deploy/test/m4/run.sh 2>&1 | tee "$OUT/run.log"
rc=${PIPESTATUS[0]}
echo "m4-backup-test: run.sh exited $rc after $(($(date +%s) - t0)) s"
exit "$rc"
