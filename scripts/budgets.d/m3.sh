# Owned by M3 vault (contracts §h). Other lanes: do not edit.
# shellcheck shell=bash
# M3a Vault budgets, sourced by scripts/budgets.sh (contracts §g.3), which
# provides report(), BIN, TMP and FAILED:
#   - the idle RSS increase with 5,000 stored values (500 keys x 10 layers)
#     is at most M3_RSS_LIMIT_KB (amended by ruling C38, see below);
#   - GET /api/vault/projects/{p}/keys answers in under 50 ms at p95 with
#     500 keys: the median of M3_RUNS sampled p95s (ruling C50, see below).
# It runs its own server (own port, data dir and unlock key under $TMP),
# because the base server has no Vault. The owner session is minted straight
# into SQLite (no passkey needed for a benchmark); every value is generated
# at run time and seeded through the API's .env import.

M3_KEYS=500
M3_LAYERS=10
# Ruling C38: the plan's 3 MB cannot hold. The frozen `redact` crate's
# known-value matcher for 5,000 x 48 B secrets is about 3.3 MB live, and its
# build peaks near 10 MB; glibc keeps most of that freed heap. M3 cannot
# release it without unsafe code. Limit = worst of three `make budgets` runs
# after the M3 fixes (9,524 kB on 2026-12-10) + 25%.
M3_RSS_LIMIT_KB=11905
M3_P95_LIMIT_MS=50
# Ruling C50: one p95 of 100 samples flaked on shared CI runners (36-53 ms
# across four runs of the same commit; locally, bursts of 110-180 ms while
# other work held the CPU). The limit stays 50 ms; the method changed: a
# warm-up, then M3_RUNS separate runs of M3_SAMPLES samples each, and the
# budget is the MEDIAN of the runs' p95s. Every sample counts within its run
# (no outlier is dropped), so a slow server fails at least two runs; one run
# caught by a neighbour's burst does not decide the result.
M3_SAMPLES=200
M3_RUNS=3
M3_WARMUP=20
M3_IDLE_SECS=10
M3_DIR="$TMP/m3"
M3_PID=""

# Stops the server: TERM, then KILL if it is still running after about 10 s.
m3_cleanup() {
  local i
  if [[ -n "$M3_PID" ]]; then
    kill "$M3_PID" 2>/dev/null || true
    for ((i = 0; i < 100; i++)); do
      kill -0 "$M3_PID" 2>/dev/null || break
      sleep 0.1
    done
    # KILL only a server that outlived the wait.
    if kill -0 "$M3_PID" 2>/dev/null; then
      kill -9 "$M3_PID" 2>/dev/null || true
    fi
    wait "$M3_PID" 2>/dev/null || true
    M3_PID=""
  fi
}
trap 'm3_cleanup; cleanup' EXIT

m3_start() {
  local unset=() v code i
  while IFS= read -r v; do unset+=(-u "$v"); done < <(compgen -e | grep '^AIO_OPS_' || true)
  M3_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')" || return 1
  M3_URL="http://127.0.0.1:$M3_PORT"
  env "${unset[@]}" \
    AIO_OPS_LISTEN="127.0.0.1:$M3_PORT" \
    AIO_OPS_PUBLIC_URL="http://localhost:$M3_PORT" \
    AIO_OPS_DATA_DIR="$M3_DIR/data" \
    AIO_OPS_AGENT_SOCKET="$M3_DIR/agent.sock" \
    AIO_OPS_VAULT_UNLOCK_KEY_FILE="$M3_DIR/keys/unlock.key" \
    "$BIN" server >>"$M3_DIR/server.log" 2>&1 &
  M3_PID=$!
  for ((i = 0; i < 100; i++)); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "$M3_URL/api/health" || true)"
    [[ "$code" == "200" ]] && return 0
    kill -0 "$M3_PID" 2>/dev/null || break
    sleep 0.1
  done
  echo "budgets m3: server never healthy:" >&2
  cat "$M3_DIR/server.log" >&2
  return 1
}

# Restarts the server and sets M3_RSS to its RSS (kB) after M3_IDLE_SECS idle.
m3_restart_idle_rss() {
  m3_cleanup
  m3_start || return 1
  sleep "$M3_IDLE_SECS"
  kill -0 "$M3_PID" 2>/dev/null || { cat "$M3_DIR/server.log" >&2; return 1; }
  M3_RSS="$(awk '/^VmRSS:/ {print $2}' "/proc/$M3_PID/status")"
  [[ -n "$M3_RSS" ]]
}

# Mints an owner with a live sudo + secrets session (prints the cookie token
# and the CSRF token), or seeds the Vault / counts its values through the API.
m3_py() {
  python3 - "$@" <<'PY'
import base64, hashlib, hmac, json, secrets, sqlite3, sys, time, urllib.request

cmd, data_dir, url = sys.argv[1], sys.argv[2], sys.argv[3]

def ulid():
    # A valid ULID starts with 0-7 (its first character holds 3 bits).
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    return secrets.choice("01234567") + "".join(secrets.choice(alphabet) for _ in range(25))

if cmd == "mint":
    now = int(time.time())
    db = sqlite3.connect(f"{data_dir}/aio-ops.db", timeout=10)
    uid, sid = ulid(), ulid()
    token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    db.execute(
        "INSERT INTO users (id, username, display_name, role, created_at) VALUES (?, ?, ?, 'owner', ?)",
        (uid, "budget", "Budget", now),
    )
    db.execute(
        "INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen_at, expires_at, ip, user_agent, sudo_until, secrets_until) "
        "VALUES (?, ?, ?, ?, ?, ?, '127.0.0.1', 'budgets', ?, ?)",
        (sid, hashlib.sha256(token.encode()).digest(), uid, now, now, now + 86400, now + 3600, now + 3600),
    )
    db.commit()
    key = open(f"{data_dir}/local.key", "rb").read()
    csrf = base64.urlsafe_b64encode(hmac.new(key, b"csrf/v1" + sid.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    print(token, csrf)
    sys.exit(0)

token, csrf = sys.argv[4], sys.argv[5]

def call(method, path, body=None):
    req = urllib.request.Request(url + path, method=method)
    req.add_header("Cookie", f"aio_session={token}")
    req.add_header("X-CSRF-Token", csrf)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data, timeout=60) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read()[:300]!r}")

project = "/api/vault/projects/shop"

if cmd == "ready":
    # The first kit makes the Vault ready; then the project and its
    # environments (development comes with it).
    layers = int(sys.argv[6])
    call("POST", "/api/vault/recovery-kit", {})
    call("POST", "/api/vault/projects", {"slug": "shop", "name": "Shop", "kind": "server_app"})
    for n in range(1, layers - 1):
        call("POST", f"{project}/environments", {"slug": f"stage{n}"})
    sys.exit(0)

if cmd == "seed":
    keys, layers = int(sys.argv[6]), int(sys.argv[7])
    envs = ["development"] + [f"stage{n}" for n in range(1, layers - 1)]
    # The shared layer first (it creates the keys), then one import per
    # environment through a prefix, each well under the 256 KiB limit.
    for layer in [None] + envs:
        prefix = "" if layer is None else f"L_{layer.upper()}_"
        text = "".join(
            f"{prefix}SVC_{k:04d}_TOKEN={secrets.token_hex(24)}\n" for k in range(keys)
        )
        pm = {} if layer is None else {prefix: layer}
        p = call("POST", f"{project}/import/preview", {"text": text, "prefix_map": pm, "source": "paste"})
        if p["refused_lines"] or p["unknown_envs"] or len(p["items"]) != keys:
            sys.exit(f"preview for {layer}: {json.dumps(p)[:300]}")
        call("POST", f"{project}/import/apply", {"preview_id": p["preview_id"]})
        time.sleep(0.1)
    sys.exit(0)

if cmd == "count":
    ks = call("GET", "/api/vault/projects/shop/keys")
    secret = sum(1 for k in ks if k["kind"] == "secret")
    values = sum(1 for k in ks for l in k["layers"] if not l["tombstone"] and l["version"] > 0)
    print(len(ks), secret, values)
PY
}

m3_budgets_run() {
  local token csrf rss0 rss1 samples p95 code t i keys secret values
  mkdir -p "$M3_DIR/data" "$M3_DIR/keys" || return 1
  chmod 700 "$M3_DIR/keys" || return 1
  head -c 32 /dev/urandom >"$M3_DIR/keys/unlock.key" || return 1
  chmod 600 "$M3_DIR/keys/unlock.key" || return 1

  # The baseline: a ready Vault (kit downloaded) with the project and its
  # 9 environments, and no value.
  m3_start || return 1
  read -r token csrf < <(m3_py mint "$M3_DIR/data" "$M3_URL") || return 1
  [[ -n "${csrf:-}" ]] || { echo "budgets m3: could not mint a session" >&2; return 1; }
  code="$(curl -s -o "$M3_DIR/status.json" -w '%{http_code}' --max-time 5 \
    -H "Cookie: aio_session=$token" "$M3_URL/api/vault/status" || true)"
  if [[ "$code" != "200" ]] || ! grep -q '"needs_recovery_kit"' "$M3_DIR/status.json"; then
    echo "budgets m3: vault status $code: $(cat "$M3_DIR/status.json")" >&2
    return 1
  fi
  m3_py ready "$M3_DIR/data" "$M3_URL" "$token" "$csrf" "$M3_LAYERS" || return 1
  m3_restart_idle_rss || return 1
  rss0="$M3_RSS"

  # 5,000 values: 500 secret keys in the shared layer and 9 environments.
  m3_py seed "$M3_DIR/data" "$M3_URL" "$token" "$csrf" "$M3_KEYS" "$M3_LAYERS" || return 1
  read -r keys secret values < <(m3_py count "$M3_DIR/data" "$M3_URL" "$token" "$csrf") || return 1
  local want=$((M3_KEYS * M3_LAYERS))
  report "m3-vault-seeded (keys/secret/values)" "$keys/$secret/$values" "$M3_KEYS/$M3_KEYS/$want" \
    "$([[ "$keys" == "$M3_KEYS" && "$secret" == "$M3_KEYS" && "$values" == "$want" ]] && echo 0 || echo 1)"

  m3_restart_idle_rss || return 1
  rss1="$M3_RSS"
  local delta=$((rss1 - rss0))
  report "m3-idle-rss-delta-kb (5,000 values; $rss0 -> $rss1)" "$delta" "<=$M3_RSS_LIMIT_KB" \
    "$((delta <= M3_RSS_LIMIT_KB ? 0 : 1))"

  # The key list, sequential and paced under the general rate limit (50 a
  # second per address): a warm-up, then M3_RUNS runs of M3_SAMPLES, each
  # run's own p95, and the median of those (ruling C50, above).
  m3_get_keys() { # prints time_total in seconds
    local code t
    read -r code t < <(LC_ALL=C curl -s -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 5 \
      -H "Cookie: aio_session=$token" "$M3_URL/api/vault/projects/shop/keys" || echo "000 0")
    if [[ "$code" != "200" ]]; then
      echo "budgets m3: GET keys answered $code" >&2
      return 1
    fi
    echo "$t"
  }
  for ((i = 0; i < M3_WARMUP; i++)); do
    m3_get_keys >/dev/null || return 1
    sleep 0.03
  done
  local run p95s=()
  for ((run = 0; run < M3_RUNS; run++)); do
    samples="$M3_DIR/samples.$run.txt"
    : >"$samples"
    for ((i = 0; i < M3_SAMPLES; i++)); do
      t="$(m3_get_keys)" || return 1
      echo "$t" >>"$samples"
      sleep 0.03
    done
    p95s+=("$(LC_ALL=C sort -n "$samples" | LC_ALL=C awk -v n="$M3_SAMPLES" '{a[NR]=$1} END {i=int(n*0.95+0.999); printf "%d", a[i]*1000 + 0.5}')")
    sleep 1
  done
  p95="$(printf '%s\n' "${p95s[@]}" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')"
  report "m3-keys-list-p95-ms ($M3_KEYS keys, median of $M3_RUNS runs x $M3_SAMPLES samples; p95s ${p95s[*]})" \
    "$p95" "<$M3_P95_LIMIT_MS" "$((p95 < M3_P95_LIMIT_MS ? 0 : 1))"
  m3_cleanup
}

if ! m3_budgets_run; then
  report "m3-vault-budgets" "error (see above)" "runs" 1
  m3_cleanup
fi
