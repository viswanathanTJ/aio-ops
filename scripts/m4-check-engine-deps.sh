#!/usr/bin/env bash
# Contract g.3: the server and aio-ops-backup never depend on
# aio-ops-backup-engine; only the backup worker links it. Checks the normal
# (non-dev) dependency closure of both with `cargo tree`.
set -euo pipefail

cd "$(dirname "$0")/.."

ENGINE=aio-ops-backup-engine
bad=0

for pkg in aio-ops-server aio-ops-backup; do
  closure=$(cargo tree --locked -p "$pkg" -e normal --all-features --target all --prefix none)
  if awk -v e="$ENGINE" '$1 == e { found = 1 } END { exit !found }' <<<"$closure"; then
    echo "m4-check-engine-deps: $pkg depends on $ENGINE (normal edges):" >&2
    cargo tree --locked -p "$pkg" -e normal --all-features --target all -i "$ENGINE" | sed 's/^/  /' >&2
    bad=1
  else
    echo "m4-check-engine-deps: $pkg does not depend on $ENGINE"
  fi
done

[[ $bad -eq 0 ]] || exit 1
echo "m4-check-engine-deps: ok"
