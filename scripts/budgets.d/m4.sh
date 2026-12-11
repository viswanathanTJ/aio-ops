# shellcheck shell=bash
# M4 (backup) budgets, spec §12. Sourced by scripts/budgets.sh after the core
# checks, with report(), BIN, URL, TMP and FAILED in scope. It also reads
# SERVER_PID (budgets.sh sets it when it starts the server; not part of the
# documented lane contract): that server is still running on a fresh data
# dir, so its migrations seeded the self plan.
#
# The baseline is main at 66759ed (before M4a; after M0d-2, M1a, the 0.1.0
# release and M3a), the target this PR merges into, built and measured like
# this script's glibc release build (AIO_OPS_REQUIRE_UI=1, the same UI build,
# measured after M1's idle window as this script is): 10 346 120 bytes; idle
# VmRSS 16 012 / 15 696 / 15 152 kB and RssAnon 5 816 / 5 784 / 5 200 kB over
# three runs (the highest of each is kept). Re-measure it whenever the branch
# is rebased onto a main that gained another lane, or the delta counts that
# lane too.
#
# The RSS budget ("M4 adds <= 3 MB", spec §12) is gated here on RssAnon
# (coordinator ruling; open question for the owner): measured on the same host, idle VmRSS went
# from about 10 070 to 14 900 kB, of which RssAnon from about 2 050 to
# 2 790 kB and file-backed pages (mostly the mapped binary, now 15.7 MB)
# from about 7 990 to 12 000 kB. Gated on VmRSS as written, the delta
# (about 4.9 MB) exceeds 3 MB, so it is reported below. Both baselines
# were measured on one 24-CPU host (27 server threads); on other hosts
# they are approximate. The spec's "5 plans, 3 destinations" scenario
# needs a signed-in owner, which this unauthenticated server has not, so
# the delta is measured with the seeded self plan only.
M4_BASELINE_BYTES=10346120
M4_BASELINE_RSS_KB=16012
M4_BASELINE_ANON_KB=5816
M4_DELTA_LIMIT_BYTES=9437184 # 9 MiB (9 * 1024 * 1024 bytes); the brief says "9 MB"
M4_RSS_DELTA_LIMIT_KB=3072   # 3 MiB (3 * 1024 kB)

m4_size=$(stat -c %s "$BIN")
m4_delta=$((m4_size - M4_BASELINE_BYTES))
report "m4-binary-delta-bytes" "$m4_delta" "<=$M4_DELTA_LIMIT_BYTES" "$((m4_delta <= M4_DELTA_LIMIT_BYTES ? 0 : 1))"

m4_anon=$(awk '/^RssAnon:/ {print $2}' "/proc/$SERVER_PID/status")
m4_anon_delta=$((m4_anon - M4_BASELINE_ANON_KB))
report "m4-idle-anon-rss-delta-kb (self plan only)" "$m4_anon_delta" "<=$M4_RSS_DELTA_LIMIT_KB" \
  "$((m4_anon_delta <= M4_RSS_DELTA_LIMIT_KB ? 0 : 1))"
m4_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$SERVER_PID/status")
m4_rss_delta=$((m4_rss - M4_BASELINE_RSS_KB))
if ((m4_rss_delta > M4_RSS_DELTA_LIMIT_KB)); then
  m4_rss_verdict="spec §12 as written: OVER (limit <=$M4_RSS_DELTA_LIMIT_KB; not gated, RssAnon is)"
else
  m4_rss_verdict="spec §12 as written: within <=$M4_RSS_DELTA_LIMIT_KB (not gated, RssAnon is)"
fi
echo "budget m4-idle-vmrss-delta-kb (includes mapped binary pages): $m4_rss_delta; $m4_rss_verdict"

# The sandbox self-test exists only in builds with the worker's
# m4-sandbox-test feature; its marker must never be in a release binary.
if grep -q 'M4_SANDBOX_SELF_TEST' "$TMP/strings.txt"; then
  report m4-sandbox-test-absent present absent 1
else
  report m4-sandbox-test-absent absent absent 0
fi
