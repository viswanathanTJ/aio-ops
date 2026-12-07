#!/usr/bin/env bash
# The root agent must stay small and auditable: its non-dev dependency closure
# must not pull in the web server, database or UI crates.
set -euo pipefail

cd "$(dirname "$0")/.."

OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

# One crate name per line in scripts/agent-deps/forbidden.d/*.txt; blank lines
# and lines starting with # are ignored.
shopt -s nullglob
LISTS=(scripts/agent-deps/forbidden.d/*.txt)
[[ ${#LISTS[@]} -gt 0 ]] || { echo "check-agent-deps: no forbidden.d/*.txt lists found" >&2; exit 2; }
FORBIDDEN=$(cat "${LISTS[@]}" | sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | jq -R -s -c 'split("\n") | map(select(length > 0)) | unique')

cargo metadata --format-version 1 --locked | jq -r --argjson forbidden "$FORBIDDEN" '
  (.packages | map({key: .id, value: .name}) | from_entries) as $name
  | (.resolve.nodes | map({key: .id, value: .}) | from_entries) as $node
  | (.packages | map(select(.name == "aio-ops-agent")) | first | .id) as $root
  | if $root == null then error("aio-ops-agent not found in workspace") else . end
  | {seen: [$root], frontier: [$root]}
  | until(.frontier | length == 0;
      .seen as $seen
      | ([.frontier[] | $node[.].deps[]
          | select(any(.dep_kinds[]; .kind != "dev")) | .pkg] | unique - $seen) as $new
      | {seen: ($seen + $new), frontier: $new})
  | .seen | map($name[.]) | map(select(. as $n | $forbidden | index($n))) | unique | .[]
' > "$OUT"

if [[ -s "$OUT" ]]; then
  echo "check-agent-deps: aio-ops-agent must not depend on:" >&2
  sed 's/^/  - /' "$OUT" >&2
  exit 1
fi
echo "check-agent-deps: ok"
