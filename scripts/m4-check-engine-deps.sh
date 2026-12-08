#!/usr/bin/env bash
# Contract g.3: the server and aio-ops-backup never depend on
# aio-ops-backup-engine; only the backup worker links it. Checks the normal
# (non-dev) dependency closure of both with `cargo tree`.
set -euo pipefail

cd "$(dirname "$0")/.."

ENGINE=aio-ops-backup-engine
command -v jq >/dev/null || { echo "m4-check-engine-deps: jq is required" >&2; exit 2; }
bad=0

in_workspace() {
  cargo metadata --no-deps --format-version 1 --locked \
    | jq -e --arg p "$1" 'any(.packages[]; .name == $p)' >/dev/null
}

for pkg in aio-ops-server aio-ops-backup; do
  if ! in_workspace "$pkg"; then
    if [[ $pkg == aio-ops-server ]]; then
      echo "m4-check-engine-deps: $pkg not found in the workspace" >&2
      exit 2
    fi
    echo "m4-check-engine-deps: $pkg is not in the workspace yet; skipped"
    continue
  fi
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
