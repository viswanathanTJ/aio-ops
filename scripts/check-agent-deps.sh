#!/usr/bin/env bash
# The root agent must stay small and auditable: its non-dev dependency closure
# must not pull in the web server, database or UI crates.
set -euo pipefail

cd "$(dirname "$0")/.."

FORBIDDEN='["axum","sqlx","aio-ops-server","aio-ops-db","aio-ops-audit","aio-ops-web-embed"]'

cargo metadata --format-version 1 | jq -r --argjson forbidden "$FORBIDDEN" '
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
' > "${TMPDIR:-/tmp}/agent-forbidden.$$"

if [[ -s "${TMPDIR:-/tmp}/agent-forbidden.$$" ]]; then
  echo "check-agent-deps: aio-ops-agent must not depend on:" >&2
  sed 's/^/  - /' "${TMPDIR:-/tmp}/agent-forbidden.$$" >&2
  rm -f "${TMPDIR:-/tmp}/agent-forbidden.$$"
  exit 1
fi
rm -f "${TMPDIR:-/tmp}/agent-forbidden.$$"
echo "check-agent-deps: ok"
