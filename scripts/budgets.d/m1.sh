# Owned by M1 (contracts §h). Other lanes: do not edit.
# shellcheck shell=bash
# M1a resource budgets. Sourced by scripts/budgets.sh (set -euo pipefail) after
# the M0 checks, with the release server still running and idle (no agent):
# uses report(), TMP and SERVER_PID, and must not `exit` or `cd`.
#
# - Idle RSS with the M1a collectors on: <= the M0 baseline + 25 MB and <= 60 MB.
# - Server CPU over an idle window: <= 1 % of one core (utime + stime from
#   /proc/<pid>/stat). The window covers several 10 s host ticks and a disk tick.
#
# The binary-size budget (< 40 MB) is budgets.sh's own check. "metrics.db <= 50
# MB at 150 series" is a unit test on the size math (crates/metrics/tests/query.rs
# size_math_150_series_fits_50_mb), as the spec asks.

M1_BASELINE_RSS_KB=10138          # M0 idle RSS (9.9 MB) measured at origin/main 7ed896a
M1_RSS_DELTA_KB=$((25 * 1024))    # M1a may add at most 25 MB
M1_RSS_CAP_KB=61440               # and the server stays under 60 MB
M1_CPU_WINDOW_S="${AIO_OPS_M1_CPU_WINDOW_S:-60}"

if [[ -z "${SERVER_PID:-}" ]] || ! kill -0 "$SERVER_PID" 2>/dev/null; then
  report "m1-idle (server running)" "no server" "running" 1
else
  # Fields 14 and 15 (utime, stime) counted after the closing ")" of the comm field.
  m1_ticks() { local s; s="$(<"/proc/$SERVER_PID/stat")"; s="${s##*) }"; read -ra f <<<"$s"; echo $((f[11] + f[12])); }
  M1_HZ="$(getconf CLK_TCK)"
  M1_T0="$(m1_ticks)"
  M1_W0="$(date +%s%N)"
  sleep "$M1_CPU_WINDOW_S"
  if kill -0 "$SERVER_PID" 2>/dev/null; then
    M1_T1="$(m1_ticks)"
    M1_W1="$(date +%s%N)"
    M1_WALL_MS=$(((M1_W1 - M1_W0) / 1000000))
    M1_USED_MS=$(((M1_T1 - M1_T0) * 1000 / M1_HZ))
    # Permille of one core, so the limit (10 = 1 %) stays integer.
    M1_CPU_PM=$((M1_USED_MS * 1000 / M1_WALL_MS))
    report "m1-idle-cpu-permille-of-core (${M1_CPU_WINDOW_S}s)" "$M1_CPU_PM ($M1_USED_MS ms CPU)" "<=10" \
      "$((M1_CPU_PM <= 10 ? 0 : 1))"

    M1_RSS="$(awk '/^VmRSS:/ {print $2}' "/proc/$SERVER_PID/status")"
    M1_RSS_LIMIT=$((M1_BASELINE_RSS_KB + M1_RSS_DELTA_KB))
    if ((M1_RSS_LIMIT > M1_RSS_CAP_KB)); then M1_RSS_LIMIT=$M1_RSS_CAP_KB; fi
    report "m1-idle-rss-kb (M0 $M1_BASELINE_RSS_KB + 25 MB, cap 60 MB)" "$M1_RSS" "<=$M1_RSS_LIMIT" \
      "$((M1_RSS <= M1_RSS_LIMIT ? 0 : 1))"
  else
    report "m1-idle (server alive after ${M1_CPU_WINDOW_S}s)" "died" "alive" 1
    cat "$TMP/server.log" >&2
  fi
fi
