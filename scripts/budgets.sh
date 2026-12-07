#!/usr/bin/env bash
# Resource budgets for the release build: binary size, cold start, idle RSS,
# and a guard against test-only routes leaking into release.
#
# Run via `make budgets` (builds the UI first). The release binary is built
# here with AIO_OPS_REQUIRE_UI=1 so the stub UI is never measured; set
# AIO_OPS_SKIP_BUILD=1 to measure an existing binary.
set -euo pipefail

cd "$(dirname "$0")/.."

SIZE_LIMIT=41943040      # 40 MB, bytes
START_LIMIT_MS=1000      # cold start to healthy /api/health
RSS_LIMIT_KB=61440       # 60 MB idle RSS
IDLE_SECS=10

BIN="${AIO_OPS_BIN:-${CARGO_TARGET_DIR:-target}/release/aio-ops}"

if [[ "$BIN" == */debug/* ]]; then
  echo "budgets: refusing to measure a debug binary: $BIN" >&2; exit 2
fi
if [[ -z "${AIO_OPS_SKIP_BUILD:-}" && -z "${AIO_OPS_BIN:-}" ]]; then
  AIO_OPS_REQUIRE_UI=1 cargo build --release --locked -p aio-ops
  BUILD_NOTE=built
else
  BUILD_NOTE="build skipped"
fi
echo "budget binary: $BIN ($BUILD_NOTE)"
[[ -x "$BIN" ]] || { echo "budgets: binary not found: $BIN" >&2; exit 2; }

TMP="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

FAILED=0
report() { # name value limit ok(0/1)
  echo "budget $1: $2 (limit $3)"
  if [[ "$4" -ne 0 ]]; then FAILED=1; echo "budget $1: FAILED" >&2; fi
}

# 1. Binary size.
SIZE="$(stat -c %s "$BIN")"
report "binary-size-bytes" "$SIZE" "<$SIZE_LIMIT" "$((SIZE < SIZE_LIMIT ? 0 : 1))"

# Warm the page cache so cold start is not dominated by disk reads (slow on
# NTFS); this still measures process startup, not first-ever file access.
"$BIN" version >/dev/null

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
URL="http://127.0.0.1:$PORT"
mkdir -p "$TMP/data"

# Start without any inherited AIO_OPS_* configuration.
UNSET=()
while IFS= read -r v; do UNSET+=(-u "$v"); done < <(compgen -e | grep '^AIO_OPS_' || true)

# 2. Cold start: spawn to first 200 from /api/health.
T0="$(date +%s%N)"
env "${UNSET[@]}" \
  AIO_OPS_LISTEN="127.0.0.1:$PORT" \
  AIO_OPS_PUBLIC_URL="http://localhost:$PORT" \
  AIO_OPS_DATA_DIR="$TMP/data" \
  AIO_OPS_AGENT_SOCKET="$TMP/agent.sock" \
  "$BIN" server >"$TMP/server.log" 2>&1 &
SERVER_PID=$!

START_MS=-1
DEADLINE=$((T0 + 5000000000))
while :; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "$URL/api/health" || true)"
  now="$(date +%s%N)"
  if [[ "$code" == "200" ]]; then START_MS=$(((now - T0) / 1000000)); break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "budgets: server exited early:" >&2; cat "$TMP/server.log" >&2; break
  fi
  if ((now > DEADLINE)); then break; fi
done
if ((START_MS < 0)); then
  report "cold-start-ms" "never healthy" "<$START_LIMIT_MS" 1
  [[ -s "$TMP/server.log" ]] && cat "$TMP/server.log" >&2
  exit 1
fi
report "cold-start-ms" "$START_MS" "<$START_LIMIT_MS" "$((START_MS < START_LIMIT_MS ? 0 : 1))"

# 3. Idle RSS after IDLE_SECS with no requests.
sleep "$IDLE_SECS"
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo "budgets: server died while idle" >&2; cat "$TMP/server.log" >&2; exit 1
fi
RSS="$(awk '/^VmRSS:/ {print $2}' "/proc/$SERVER_PID/status")"
report "idle-rss-kb" "$RSS" "<$RSS_LIMIT_KB" "$((RSS < RSS_LIMIT_KB ? 0 : 1))"

# 4. The real UI is embedded (not the stub), and no test hook leaked into the
# release build (P19): the strings guard finds no `__test/clock`, GET
# /__test/clock falls back to the SPA index.html, and POST is never accepted.
UI_OK=1; LEAK_OK=1
INDEX_CODE="$(curl -s --max-time 5 -o "$TMP/index.html" -w '%{http_code}' "$URL/" || true)"
TEST_CODE="$(curl -s --max-time 5 -o "$TMP/test.html" -w '%{http_code}' "$URL/__test/clock" || true)"
POST_CODE="$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' -X POST "$URL/__test/clock" || true)"
if [[ "$INDEX_CODE" == "200" ]] && grep -q '<title>AIO Ops</title>' "$TMP/index.html"; then UI_OK=0; fi
if [[ "$INDEX_CODE" == "200" && "$TEST_CODE" == "200" && ( "$POST_CODE" == "404" || "$POST_CODE" == "405" ) ]] \
  && cmp -s "$TMP/index.html" "$TMP/test.html"; then LEAK_OK=0; fi
report "ui-embedded (title 'AIO Ops')" "$([[ $UI_OK -eq 0 ]] && echo yes || echo no)" "yes" "$UI_OK"
report "test-route-leak (/__test/clock serves index.html)" \
  "$([[ $LEAK_OK -eq 0 ]] && echo "index.html, POST $POST_CODE" || echo "GET $TEST_CODE, POST $POST_CODE, or body differs")" "index.html, POST 404/405" "$LEAK_OK"
# Not `strings | grep -q`: grep exits early, strings can die of SIGPIPE, and
# pipefail then turns that into a wrong answer.
strings "$BIN" >"$TMP/strings.txt"
if grep -q '__test/clock' "$TMP/strings.txt"; then
  report test-hooks-absent present absent 1
else
  report test-hooks-absent absent absent 0
fi

# Lane scenarios (contracts §g.3): each scripts/budgets.d/<lane>.sh is sourced
# here and may use report(), BIN, URL, TMP and FAILED.
for lane_budget in scripts/budgets.d/*.sh; do
  [[ -e "$lane_budget" ]] || continue
  # shellcheck source=/dev/null
  source "$lane_budget"
done

if ((FAILED)); then echo "budgets: FAILED" >&2; exit 1; fi
echo "budgets: all passed"
