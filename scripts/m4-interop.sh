#!/usr/bin/env bash
# M4a interop check (ADR 0010, gate G2): RusticEngine and upstream restic
# 0.17 (image pinned by digest in deploy/test/m4/spike/compose.yaml) read each
# other's repositories, on a local directory and on S3 (SeaweedFS, pinned).
#
#   ours -> restic: restic snapshots, check --read-data and restore, then a
#                   byte-for-byte diff against the source tree
#   restic -> ours: restic writes, crates/backup-engine/examples/interop.rs
#                   restores, diff
#
# The fixture is a few MB of fresh random data built at run time. The repo
# password and S3 keys are generated at run time into files in the run dir
# (never literals, never in argv). Containers carry the aio-m4a- prefix and
# are removed on exit.
#
# Env: M4_CONTAINER (podman|docker; default podman if present, else docker),
#      M4_INTEROP_SCRATCH (default /data/v2k-ops-m4a-scratch if it exists,
#      else a fresh temp dir), M4_INTEROP_MB (default 8),
#      M4_INTEROP_S3_PORT (default 39334).
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
COMPOSE_FILE=$ROOT/deploy/test/m4/spike/compose.yaml
MB=${M4_INTEROP_MB:-8}
S3_PORT=${M4_INTEROP_S3_PORT:-39334}
BUCKET=aio-m4a-interop

if [[ -n ${M4_CONTAINER:-} ]]; then
  CT=$M4_CONTAINER
elif command -v podman >/dev/null; then
  CT=podman
else
  CT=docker
fi
command -v "$CT" >/dev/null || { echo "m4-interop: $CT not found" >&2; exit 2; }
command -v jq >/dev/null || { echo "m4-interop: jq is required" >&2; exit 2; }

if [[ -n ${M4_INTEROP_SCRATCH:-} ]]; then
  SCRATCH=$M4_INTEROP_SCRATCH
elif [[ -d /data/v2k-ops-m4a-scratch ]]; then
  SCRATCH=/data/v2k-ops-m4a-scratch
else
  SCRATCH=$(mktemp -d)
  OWN_SCRATCH=1
fi
RUN=$SCRATCH/interop-run
FIXTURE=$RUN/fixture
rm -rf "$RUN" 2>/dev/null || { command -v podman >/dev/null && podman unshare rm -rf "$RUN"; } || true
mkdir -p "$RUN"
chmod 700 "$RUN"

# Rootless podman maps container root to us; rootful docker needs the
# container to run as us, or repos it writes would be unreadable to the
# example.
USERARG=()
[[ $CT == docker ]] && USERARG=(--user "$(id -u):$(id -g)")

export M4_SPIKE_DIR=$RUN M4_SPIKE_FIXTURE=$FIXTURE M4_SPIKE_S3_PORT=$S3_PORT

log() { printf '== %s\n' "$*"; }
compose() { "$CT" compose -f "$COMPOSE_FILE" "$@"; }
restic() { compose run --rm -T "${USERARG[@]}" restic "$@"; }
rand() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

cleanup() {
  local rc=$?
  set +e
  # Files restic restored may belong to a mapped uid: remove them from
  # inside a container before the plain rm.
  if [[ -d $RUN ]]; then
    compose run --rm -T "${USERARG[@]}" --entrypoint sh restic -c \
      'rm -rf /work/restic-restore-* /work/restic-repo /work/restic-cache' >/dev/null 2>&1
  fi
  compose --profile tools down -v --remove-orphans >/dev/null 2>&1
  "$CT" volume rm -f aio-m4a-spike-s3data >/dev/null 2>&1
  "$CT" network rm -f aio-m4a-spike-net >/dev/null 2>&1
  rm -rf "$RUN" 2>/dev/null || { [[ $CT == podman ]] && podman unshare rm -rf "$RUN"; }
  [[ -z ${OWN_SCRATCH:-} ]] || rmdir "$SCRATCH" 2>/dev/null
  [[ $rc -eq 0 ]] || echo "m4-interop: FAILED (exit $rc)" >&2
  exit "$rc"
}
trap cleanup EXIT

secrets() {
  mkdir -p "$RUN/s3-config"
  rand 24 > "$RUN/password"
  local id secret
  id=interop$(rand 8); secret=$(rand 20)
  printf '%s\n%s\n' "$id" "$secret" > "$RUN/s3-creds"
  printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' "$id" "$secret" \
    > "$RUN/aws-credentials"
  printf '{"identities":[{"name":"interop","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Admin","Read","Write","List","Tagging"]}]}\n' \
    "$id" "$secret" > "$RUN/s3-config/s3.json"
  chmod 600 "$RUN/password" "$RUN/s3-creds" "$RUN/aws-credentials"
  chmod 644 "$RUN/s3-config/s3.json"
  chmod 755 "$RUN/s3-config"
}

fixture() {
  mkdir -p "$FIXTURE"
  # Fresh bytes from os.urandom: no chunk repeats, so dedup cannot hide a
  # difference. Modes stay 644/755 so a mapped-uid restore is still readable.
  python3 -I - "$FIXTURE" "$MB" <<'PY'
import os, sys
root, mb = sys.argv[1], int(sys.argv[2])
def put(rel, data, mode=0o644):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.chmod(p, mode)
for i in range(3):
    put(f"big/blob{i}.bin", os.urandom((mb << 20) // 3))
for i in range(40):
    put(f"d{i % 5}/e{i % 3}/f{i}.dat", os.urandom(1 + (i * 997) % 6000))
put("empty.txt", b"")
put("run.sh", b"#!/bin/sh\nexit 0\n", 0o755)
put("unicode/café 名前.txt", os.urandom(300))
os.symlink("d0/e0/f0.dat", os.path.join(root, "link-to-file"))
os.symlink("d1", os.path.join(root, "link-to-dir"))
os.makedirs(os.path.join(root, "empty-dir"), exist_ok=True)
for d, _, _ in os.walk(root):
    os.chmod(d, 0o755)
PY
  log "fixture: $(find "$FIXTURE" -type f | wc -l) files, $(du -sb "$FIXTURE" | cut -f1) bytes"
}

up() {
  compose up -d s3
  local ok=
  for _ in $(seq 60); do
    curl -s -o /dev/null "http://127.0.0.1:$S3_PORT/" && { ok=1; break; }
    sleep 1
  done
  [[ -n $ok ]] || { echo "m4-interop: s3 did not start" >&2; exit 1; }
  # restic creates a missing bucket on init; our engine expects it to exist.
  restic -r "s3:http://s3:8333/$BUCKET/probe" init >/dev/null 2>&1 \
    || restic -r "s3:http://s3:8333/$BUCKET/probe" cat config >/dev/null
  log "s3 ready on :$S3_PORT, bucket $BUCKET"
}

build_example() {
  BIN=$(cargo build --locked -p aio-ops-backup-engine --example interop --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .target.name == "interop" and .executable != null) | .executable' \
    | tail -1)
  [[ -x $BIN ]] || { echo "m4-interop: example not built" >&2; exit 1; }
}

interop() { # args...; secrets only through files named in the environment
  AIO_INTEROP_PASSWORD_FILE=$RUN/password AIO_INTEROP_S3_CREDS_FILE=$RUN/s3-creds \
    AIO_INTEROP_CACHE=$RUN/cache "$BIN" "$@"
}

# restic in a rootless container may fail to set security.selinux xattrs that
# our snapshot recorded (restic 0.17 has no --exclude-xattr). Accept a
# non-zero exit only if every reported error is that xattr.
restic_restore() { # repo, target
  local out rc=0 ignored total
  out=$(restic -r "$1" restore latest --target "$2" 2>&1) || rc=$?
  printf '%s\n' "$out"
  [[ $rc -eq 0 ]] && return
  ignored=$(grep -c 'ignoring error' <<<"$out" || true)
  total=$(sed -n 's/^Fatal: There were \([0-9]*\) errors$/\1/p' <<<"$out")
  if [[ $ignored -eq 0 || $ignored != "$total" ]] \
    || grep 'ignoring error' <<<"$out" | grep -qv 'security.selinux: permission denied'; then
    echo "m4-interop: restic restore failed (exit $rc)" >&2; return 1
  fi
  log "restic restore: only security.selinux xattr errors ($ignored)"
}

same() { # label, restored root, source root
  diff -r --no-dereference "$3" "$2" || { echo "m4-interop: $1: restore differs" >&2; exit 1; }
  log "$1: identical"
}

ours_to_restic() { # label, restic repo spec (as seen inside the container)
  log "$1: restic reads what we wrote"
  restic -r "$2" snapshots
  restic -r "$2" check --read-data
  restic_restore "$2" "/work/restic-restore-$1"
  same "$1" "$RUN/restic-restore-$1/${FIXTURE#/}" "$FIXTURE"
}

restic_to_ours() { # label, restic repo spec, our repo spec
  log "$1: we read what restic wrote"
  restic -r "$2" init
  restic -r "$2" backup /src --host restic
  interop restore "$3" "$RUN/ours-restore-$1"
  same "$1" "$RUN/ours-restore-$1/src" "$FIXTURE"
}

secrets
fixture
up
build_example

log "ours -> restic (fs)"
interop write "$RUN/repo-fs" "$FIXTURE"
ours_to_restic fs-ours /work/repo-fs

log "ours -> restic (s3)"
interop write "s3:http://127.0.0.1:$S3_PORT/$BUCKET/ours" "$FIXTURE"
ours_to_restic s3-ours "s3:http://s3:8333/$BUCKET/ours"

restic_to_ours fs-theirs /work/restic-repo "$RUN/restic-repo"
restic_to_ours s3-theirs "s3:http://s3:8333/$BUCKET/theirs" "s3:http://127.0.0.1:$S3_PORT/$BUCKET/theirs"

log "m4-interop: ok"
