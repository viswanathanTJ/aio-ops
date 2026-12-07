#!/usr/bin/env bash
# Enforces the crate layer rules of contracts §a.0 from `cargo metadata`:
#   1. Interface crates never depend on an implementation crate or on the
#      server, cli or binary crates.
#   2. An implementation crate never depends on another lane's implementation
#      crate. Foundation crates (core, db, audit, auth, proto) and interface
#      crates are open to everyone.
#   3. aio-ops-agent depends only on aio-ops-core and aio-ops-proto among the
#      workspace crates (external crates: scripts/check-agent-deps.sh).
#   5. aio-ops-test-support is a dev-dependency only: it is absent from the
#      non-dev dependency closure of the `aio-ops` binary (contracts §g.3).
#      Without a fixture argument the same is also asserted on the output of
#      `cargo tree -p aio-ops -e normal,build`.
# Lane crates are classified by `[package.metadata.aio-ops] lane = "..."` in
# their manifest. A workspace crate with no lane that is not in the explicit
# foundation / interface / application lists below is an error (rule 4), so a
# new crate cannot slip past the checks unclassified. Rule 4 also rejects a
# lane value outside the closed set m1, m2, m3, m4 (contracts §g.3) and access
# (the M0d lane), so a typo cannot create a lane of its own.
#
# Usage: scripts/check-crate-layers.sh [METADATA.json]
# With no argument it runs `cargo metadata`; the argument is for the self-test
# in scripts/tests/crate-layers/.
set -euo pipefail

if [[ $# -ge 1 ]]; then
  META=$(cat "$1")
else
  cd "$(dirname "$0")/.."
  META=$(cargo metadata --format-version 1 --locked)
fi

if ! jq -e '[.packages[] | select(.source == null)] | length > 0' <<<"$META" >/dev/null; then
  echo "check-crate-layers: the metadata lists no workspace packages" >&2
  exit 1
fi

OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

jq -r '
  def lane: ((.metadata // {})["aio-ops"] // {}).lane // null;
  def class($n; $l):
    if (["aio-ops-core", "aio-ops-db", "aio-ops-audit", "aio-ops-auth", "aio-ops-proto"] | index($n)) != null then "foundation"
    elif (["aio-ops-secrets", "aio-ops-hub", "aio-ops-redact", "aio-ops-netguard"] | index($n)) != null
         or ($n | endswith("-api")) then "interface"
    elif (["aio-ops-server", "aio-ops-cli", "aio-ops", "aio-ops-agent", "aio-ops-web-embed", "aio-ops-test-support"] | index($n)) != null then "app"
    elif $l != null then "implementation"
    else "unclassified" end;

  (.packages | map(select(.source == null) | {key: .id, value: {name: .name, lane: lane}}) | from_entries) as $ws
  | ($ws | map_values(.name + "") ) as $name
  | ($ws | map_values(class(.name; .lane))) as $class
  | [.resolve.nodes[] | .id as $from | .deps[]
      | {from: $from, to: .pkg, dev: (all(.dep_kinds[]; .kind == "dev"))}] as $all
  | [.resolve.nodes[] | select($ws[.id] != null) | .id as $from
      | .deps[] | select($ws[.pkg] != null)
      | {from: $from, to: .pkg, dev: (all(.dep_kinds[]; .kind == "dev"))}] as $edges
  | (
      # Rule 1
      [$edges[] | $name[.to] as $target | select($class[.from] == "interface"
          and ($class[.to] == "implementation"
               or (["aio-ops-server", "aio-ops-cli", "aio-ops", "aio-ops-agent", "aio-ops-web-embed", "aio-ops-test-support"] | index($target)) != null))
        | "rule 1 (interface crate depends on an implementation crate or an application crate): \($name[.from]) -> \($name[.to])"],
      # Rule 2
      [$edges[] | select($class[.from] == "implementation" and $class[.to] == "implementation"
                         and $ws[.from].lane != $ws[.to].lane)
        | "rule 2 (cross-lane implementation dependency, lanes \($ws[.from].lane) and \($ws[.to].lane)): \($name[.from]) -> \($name[.to])"],
      # Rule 4
      [$ws | to_entries[] | select($class[.key] == "unclassified")
        | "rule 4 (workspace crate has no [package.metadata.aio-ops] lane and is not a listed foundation, interface or application crate): \(.value.name)"],
      [$ws | to_entries[] | (.value.lane | tostring) as $lane | select(.value.lane != null
          and ((["m1", "m2", "m3", "m4", "access"] | index($lane)) == null))
        | "rule 4 (lane must be one of m1, m2, m3, m4, access): \(.value.name) has unknown lane \"\(.value.lane)\""],
      # Rule 3
      ( ($ws | to_entries | map(select(.value.name == "aio-ops-agent") | .key) | first) as $root
        | if $root == null then []
          else
            # The closure runs through external crates too; only workspace
            # crates are reported.
            ([$all[] | select(.dev | not)] | group_by(.from) | map({key: .[0].from, value: map(.to)}) | from_entries) as $adj
            | {seen: [$root], frontier: [$root]}
            | until(.frontier | length == 0;
                .seen as $seen
                | ([.frontier[] | $adj[.] // [] | .[]] | unique - $seen) as $new
                | {seen: ($seen + $new), frontier: $new})
            | .seen[1:] | map(select($ws[.] != null) | $name[.])
            | map(select(. != "aio-ops-core" and . != "aio-ops-proto"))
            | map("rule 3 (agent may use only aio-ops-core and aio-ops-proto): aio-ops-agent -> \(.)")
          end ),
      # Rule 5
      ( ($ws | to_entries | map(select(.value.name == "aio-ops") | .key) | first) as $bin
        | if $bin == null then []
          else
            ([$all[] | select(.dev | not)] | group_by(.from) | map({key: .[0].from, value: map(.to)}) | from_entries) as $adj
            | {seen: [$bin], frontier: [$bin]}
            | until(.frontier | length == 0;
                .seen as $seen
                | ([.frontier[] | $adj[.] // [] | .[]] | unique - $seen) as $new
                | {seen: ($seen + $new), frontier: $new})
            | .seen | map($name[.] // empty) | map(select(. == "aio-ops-test-support"))
            | map("rule 5 (aio-ops-test-support is in the release graph of aio-ops): the non-dev dependency closure of aio-ops reaches \(.)")
          end )
    ) | .[]
' <<<"$META" >"$OUT"

if [[ -s "$OUT" ]]; then
  echo "check-crate-layers: violations:" >&2
  sed 's/^/  - /' "$OUT" >&2
  exit 1
fi
if [[ $# -eq 0 ]]; then
  # The same rule on cargo's own view of the release graph.
  TREE=$(cargo tree --locked -p aio-ops -e normal,build --prefix none)
  if grep -q '^aio-ops-test-support ' <<<"$TREE"; then
    echo "check-crate-layers: rule 5 (aio-ops-test-support is in the release graph of aio-ops): cargo tree -p aio-ops -e normal,build lists it" >&2
    exit 1
  fi
fi
echo "check-crate-layers: ok"
