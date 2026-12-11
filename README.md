# AIO Ops

AIO Ops is an open-source, single-binary control panel for one Linux server.
It runs, deploys, monitors, backs up and secures everything on the box from one
place: Docker containers, compose stacks, native processes, system services,
cron jobs and the host itself. It replaces a pile of separate tools: a PaaS
(Coolify, Dokploy), a secrets manager (Infisical), an uptime monitor (Uptime
Kuma), a backup UI (Backrest), a metrics agent (Beszel, Netdata) and
hand-written nginx, certbot and cron scripts. It is written in Rust and targets
under 60 MB of RAM and under 1% CPU at idle.

**Status: M0 (M0a–M0c) done: setup, sign-in, users, roles, invites and the audit log work. The first release, v0.0.1, follows once the owner signs it off.**

## Design principles

- **One binary, no runtime dependencies.** SQLite and the web UI are embedded.
- **Never build on the server.** CI builds images; AIO Ops pulls and runs them.
- **Adopt, don't replace.** Existing compose projects, systemd services, crontabs
  and nginx sites are discovered and adopted in place, without restarts.
- **Secure by default.** Passkeys, write-only secrets behind a passkey check,
  scoped tokens, an IP allowlist from first run, and a full audit log.
- **Honest about limits.** The UI says what each protection does and does not cover.
- **Generic and configurable.** Nothing is tied to one person's setup.

## Features

All features below are planned. The milestone is shown next to each area.

### First-run setup and hardening (planned: M0)
- One-time setup token printed at install; expires after 30 minutes or first use. (M0b)
- Setup finishes only after one passkey (a second is optional), acknowledged recovery codes, a
  downloaded recovery kit, an IP allowlist decision (M0b) and a passing notification test (M1).
- Discovery (read-only) of containers, compose projects, systemd services,
  crontabs and timers, nginx sites, local Postgres/MySQL and listening ports.
- Adopt any discovered item in place.
- Hardening checklist that stays on the Security screen: SSH password login,
  firewall, ports bypassing the proxy, pending updates, reboot required, fail2ban.

### Authentication and access (planned: M0)
- Sign in with passkey (primary; usernameless), SSO (Google or any OIDC, email allowlist), or
  password plus a mandatory second factor. There is no password-only sign-in. Passkey, password plus TOTP and recovery codes work today (M0b); SSO is later.
- Secrets step-up: any secret create, show, edit or delete needs a fresh passkey
  check (5 minutes).
- Sudo mode: users, sign-in methods, allowlist, production deploys, deletes and
  restores need a fresh passkey check (10 minutes). Changing your own credentials
  already asks for it (M0b).
- IP allowlist (IPs or CIDRs) with two scopes and a self-block guard (M0b), new-IP approval link by Telegram or email, and
  optional trusted networks (Tailscale, WireGuard, NetBird, ZeroTier, custom CIDR).
- Break-glass over SSH to add an IP or reset passkeys (M0b, audited).
- Sessions with 12-hour idle and 7-day absolute limits, listed per device and revocable (M0b).

### Containers and compose (planned: M2)
- Apps with environments (for example `prod`, `pre`), each with a source, tag
  rule, domains, env targets, health check and runtime limits.
- Sources: registry image, compose project (with a generated override), or an
  adopted existing project or container.
- Start, stop, restart, redeploy, recreate, scale (compose), logs, metrics, terminal.
- Memory, CPU, restart policy, stop grace period and kept-image limits.
- Flags containers published on `0.0.0.0` and offers a one-click, diffed fix to
  bind to `127.0.0.1` behind the proxy.

### Native processes (planned: M2)
- Run any command on the host (Python, Node, Go, Java and so on) as a non-root user.
- Per-process settings: working directory, restart policy with backoff, stop
  signal, health check, port, resource limits, pre-start and post-deploy commands.
- A managed systemd unit per process, so apps survive panel restarts and use cgroup limits.
- Release deploys from a GitHub Release asset, URL or local path, with a `current`
  symlink switch and up to 5 releases kept for rollback.
- Adopt existing systemd services, monitor-only by default with optional control.

### Deployments (planned: M2)
- Triggers: deploy hook with a bearer token, GitHub release webhook, registry
  watch (5-minute poll), manual, and rollback.
- Strategies: zero-downtime (start, health check, switch proxy, drain) or stop-then-start.
- `wait: true` lets CI block until the deploy is healthy (200) or failed (409).
- Optional production approval step that needs an Owner with sudo mode.
- Timestamped deploy log with secrets always masked; keep 1 to 20 images or releases.

### Domains, proxy and TLS (planned: M2; built-in proxy later)
- Managed nginx: one site file per domain, `nginx -t` before every reload;
  hand-written sites are imported read-only until you opt in.
- A built-in proxy that terminates TLS itself, with no nginx needed (later).
- ACME certificates (Let's Encrypt, optional ZeroSSL) via HTTP-01 or DNS-01
  wildcards, renewed 30 days before expiry.
- Per-domain HTTPS and www redirects, basic auth, IP allowlist, body size,
  WebSocket support and custom headers.

### Vault: secrets and config (planned: M3)
- Projects group keys for server apps and external apps (Android, web, backend).
- Targets: server app environments, external build targets, GitHub repositories
  and web host env settings.
- Per-key exposure (public-safe or server-only); client targets refuse server-only keys.
- Layering: project shared, environment override, final value.
- Write-only by default; viewing requires the secrets step-up.
- Full version history; restore creates a new version.
- Import from `.env` files (secret vs plain classification, prefix mapping).
- Delivery to server apps through tmpfs files or per-key `*_FILE`; to developer
  machines with `env pull`; to other machines with `aio-ops run`, which keeps an
  encrypted last-good copy.
- "Not applied" markers until a target is redeployed, plus rotation reminders (default 365 days).
- Rotate everywhere in one action: add, push, restart or rebuild with live status,
  verify, then a provider revoke checklist.

### Runtime config for client apps (planned: later)
- Client apps (Android, web, desktop) load config at runtime from a read-only
  `/config/v1/<project>/<target>` endpoint, so a value change needs no rebuild.
- Only public-safe keys are served; server-only keys are refused for client
  targets, because anything shipped in an app can be extracted.
- Per-project, revocable and rate-limited client keys.
- Optional signed-in delivery (identity provider JWT checked against its JWKS)
  and optional Play Integrity / App Attest attestation.
- Ed25519-signed responses, ETag caching with app-side fallback to the last good
  copy, minimum app version per key, and aggregate-only fetch statistics.

### Connectors (planned: M3)
- Push Vault values to Vercel, GitHub (Actions secrets and variables) and
  Supabase (Edge Function secrets). The Vault stays the source of truth.
- Scoped, expiring access token stored in the Vault, with an expiry reminder.
- Mapping from Vault keys to platform projects, environments and sensitive/plain type.
- Change preview (add, update, remove) before every sync; removals are never automatic.
- Optional redeploy after sync, followed to Ready or Error, recommended for build-time values.
- Drift detection ("Changed outside AIO Ops": overwrite or import) and a guard that
  blocks server-only keys mapped to browser-bundled names such as `NEXT_PUBLIC_*`.

### Env compare (planned: M3)
- Side-by-side final env of two environments of one app (for example prod and pre).
- Per-key source layer and state: Missing, Empty, Placeholder, Differs, Not applied.
- Edit through the normal Vault rules and restart from the compare view.

### Monitoring (planned: M1)
- **Host:** CPU per core, load, memory, swap, disk and inodes, disk I/O, network,
  temperatures, uptime, pending updates and reboot-required, sampled every 10 s.
- **Apps:** CPU, memory, network, block I/O, restarts, uptime and health for
  containers and processes.
- **Services:** status, memory, CPU, restart count and failed state of systemd
  units, with recent journal lines.
- **Cron:** discovery of crontabs, `/etc/cron.d` and timers; an optional wrapper
  records exit code, duration and output; missed-run detection.
- **Logs:** container, journald and file logs with live tail, search and download;
  built-in parsers (nginx, Python, Postgres, Redis, JSON, logfmt, syslog),
  multi-line joining and a tantivy index per app, environment and day.
- **Uptime:** HTTP(S) with keyword checks, TCP, ping, DNS, TLS expiry and push
  heartbeats, every 30 s to 24 h, with an optional public status page.
- **Security:** SSH logins, fail2ban bans, new listening ports, `0.0.0.0` ports,
  new-device sign-ins and bad hook tokens.
- Metric retention: 10 s samples for 24 h, 1-minute rollups for 7 days, 1-hour for 90 days.

### Alerts (planned: M1)
- Channels: Telegram, Discord, Slack, email (SMTP), WhatsApp (Cloud API), ntfy,
  Gotify and HMAC-signed webhooks; several accounts per type.
- Rules map event type and severity to channels, with quiet hours (critical breaks
  through) and an optional daily digest.
- One alert per incident, and a "Resolved" message when it clears.

### Backups and restore (planned: M4)
- Plans combine sources, schedule, retention, destinations and an enabled flag.
- Sources: Postgres/MySQL dumps (container or host), Docker volumes, folders, and
  AIO Ops itself (database plus encrypted Vault export), which is always present.
- Cron or "every N minutes if data changed" schedules; keep-last plus daily,
  weekly and monthly retention.
- Destinations: local disk, S3-compatible, Google Drive, Dropbox, OneDrive, SFTP and
  WebDAV, with several accounts and per-destination status.
- Encrypted, deduplicated, restic-compatible repositories.
- Restore to the original or a new location, with dry-run restores into a scratch container.
- Scheduled restore tests verified by a command, plus a coverage view of unprotected data.
- Per-plan enable/disable and a global "Pause all" with undo.

### Users, roles and audit (planned: M0)
- Roles: Owner, Operator, Viewer. (M0c)
- Invite users by a single-use link, valid 48 hours; they register a passkey or password plus TOTP. (M0c)
  The owner copies the link from the screen. Sending it by email is planned.
- Append-only, hash-chained audit log of actor, IP, action, target, summary
  (never secret values) and result; filters, chain verification, export as JSON or CSV;
  kept 1 year by default. (M0c) Before/after diffs in the summary are planned.
  An export is streamed: a CSV cut off by a server error has no end marker (a JSON one
  loses its closing `]`), so check the last `seq` against the log before relying on it.

### CLI and API (planned: M0 skeleton, full commands M3)
- Break-glass commands on the server: `setup-token`, `allowlist`, `user list|reset-passkeys` (M0b) and `audit verify|export` (M0c).
- The same binary is the CLI and also installs alone on Linux, macOS and Windows.
- Browser login with a passkey: loopback callback (OAuth code + PKCE), paste-a-code
  for SSH sessions, or a device code. Tokens live in the OS keychain.
- Server addresses resolve from a bare domain via `.well-known`, DNS TXT or a default host.
- Env commands modelled on `vercel env` and `gh secret`: `link`, `env ls|set|rm|import|diff|pull`,
  and `run` to inject env without writing a file. Values never go through argv.
- Other commands: `status`, `deploy`, `logs`, `backup`, `allowlist`, `user`, `cron run`,
  `tokens`, `logout`, `doctor`.
- REST API (OpenAPI 3.1, `/api/v1`) covering everything the UI does.
- Scoped machine tokens (`deploy`, `env:read`, `config`, `heartbeat`, `read:all`) with
  optional expiry and IP allowlist; machine tokens cannot write secrets.

### Web terminal (planned: milestone not yet assigned)
- Browser terminal (xterm.js) to the host, a container or a process app.
- Owner only by default, grantable to Operators per target; opening needs sudo mode,
  and a root shell needs an explicit, red-flagged choice.
- 15-minute idle limit, 8-hour absolute limit, 5 concurrent sessions per user.
- Every session is audited; optional encrypted asciinema recording, off by default,
  with hard size caps.
- Tabs, search in scrollback, per-app snippets that are never auto-run, and an admin
  view with kill session and read-only live watch.

## Using AIO Ops

### Install on a server

AIO Ops runs as two systemd services behind your own TLS reverse proxy:

- `aio-ops-agent` runs as root. It accepts commands only from the server, over a Unix socket.
- `aio-ops-server` runs as the unprivileged `aio-ops` user, serving the web UI and API on
  `127.0.0.1:8484`.

The steps below use Ubuntu with nginx and certbot. Replace `ops.example.com` with your
domain throughout.

**1. Point a DNS name at the server.** Create an `A` record (and an `AAAA` record if you
use IPv6) for `ops.example.com`. Passkeys need a real domain, so a bare IP address won't
work. If your DNS provider offers a proxy (for example Cloudflare's orange cloud), use
DNS-only. Otherwise AIO Ops sees the proxy's address instead of the visitor's, and the
IP allowlist and per-IP limits stop working (see "Behind a reverse proxy" below).

**2. Install the binary, user, config and services.** `install.sh` downloads the release,
checks it against `SHA256SUMS`, and stops without changing anything if the checksum fails:

```sh
curl -fsSLO https://raw.githubusercontent.com/viswanathanTJ/aio-ops/main/deploy/install.sh
sudo bash install.sh --no-start                     # latest release
sudo bash install.sh --version v0.0.1 --no-start    # or a specific one
```

While the repository is private, set `GITHUB_TOKEN` (`sudo GITHUB_TOKEN=... bash install.sh`),
or install offline. To install offline, put the release tarball, its `SHA256SUMS` and
`deploy/install.sh` in one folder on the server and run:

```sh
sudo bash install.sh --from-file aio-ops-v0.0.1-x86_64-linux-musl.tar.gz --no-start
```

The installer creates the following, and only these:

| Path | What it is |
|---|---|
| `/usr/local/bin/aio-ops` | The single binary, used for the server, the agent and the CLI. |
| `aio-ops` system user and group | The account the web server runs as. |
| `/etc/aio-ops/config.toml` | Configuration. Never overwritten on a re-run. |
| `/var/lib/aio-ops` | Database and keys. Mode 0700, owned by `aio-ops`. |
| `/etc/systemd/system/aio-ops-{agent,server}.service` | The two units. |

`--no-start` installs everything without enabling the services, so you can set the public
URL first. Without `--no-start` the installer won't start anything while `public_url` is
still the `ops.example.com` placeholder.

**3. Set your public URL.** It must match the address users open in the browser, because
passkeys and invite links depend on it:

```sh
sudo sed -i 's|^public_url = .*|public_url = "https://ops.example.com"|' /etc/aio-ops/config.toml
```

**4. Add the nginx site.** Send the client address in `X-Forwarded-For`. AIO Ops trusts that
header only from `trusted_proxies` (by default `127.0.0.1/32`):

```sh
sudo tee /etc/nginx/sites-available/ops.example.com.conf >/dev/null <<'EOF'
server {
    listen 80;
    listen [::]:80;
    server_name ops.example.com;

    location / {
        proxy_pass http://127.0.0.1:8484;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
EOF
sudo ln -s /etc/nginx/sites-available/ops.example.com.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

**5. Get a TLS certificate.** certbot edits only this site and redirects HTTP to HTTPS:

```sh
sudo certbot --nginx -d ops.example.com --redirect
```

**6. Start the services and check them:**

```sh
sudo systemctl enable --now aio-ops-agent aio-ops-server
curl -s http://127.0.0.1:8484/api/health      # {"status":"ok","version":"0.0.1","agent":"up"}
curl -s https://ops.example.com/api/health    # the same, through nginx and TLS
```

If `agent` is not `up`, read `journalctl -u aio-ops-agent -u aio-ops-server -n 50`.

To **upgrade**, run `sudo bash install.sh --version vX.Y.Z` (without `--no-start`). It keeps
your config and data, and restarts both services onto the new binary. To **uninstall**,
run `sudo systemctl disable --now aio-ops-agent aio-ops-server`, then delete the files in
the table. Back up `/var/lib/aio-ops` first, because it holds your users and audit log.

### First-run setup

With the services running:

1. Get the setup link. The server prints a new link to its log at every start while
   setup is open, and each new link replaces the earlier one, so after a restart use the
   latest: `journalctl -u aio-ops-server -n 50`. If it has scrolled away or expired, run
   `sudo aio-ops setup-token` on the server. It prints a fresh link that works for
   30 minutes and replaces any earlier link. Once setup is complete the command refuses.
2. Open the link in your browser, for example `https://ops.example.com/setup?token=...`.
3. Pick a username and register one passkey (a second one is optional).
4. Save the 10 recovery codes and tick the acknowledgement.
5. Download the recovery kit (see below).
6. Decide the IP allowlist: add your current IP, or leave it empty for now.
   An empty allowlist lets everyone in, and the owner sees a banner saying so.
   If the page warns that your address looks like the reverse proxy, fix the proxy
   first (see "Behind a reverse proxy" below).
7. Optionally set a password and an authenticator app (you can also do this later in
   My account), then press Finish setup. You are signed in as the Owner.

### Signing in and recovery

- **Passkey.** Press "Sign in with a passkey". It is usernameless: the browser
  offers the passkeys it holds for the panel, so you do not type a username.
- **Password plus TOTP.** Enter username and password, then the 6-digit code from
  your authenticator app. There is no password-only sign-in.
- **Recovery codes.** Each of the 10 codes works once. Recovery-code sign-in is
  always available, whatever the sign-in method toggles say, so you cannot lock
  yourself out by switching methods off. Regenerate the codes in your account
  settings when you run low.
- **Changing your own credentials** (adding or removing a passkey, setting or
  changing the password, enrolling or turning off TOTP, regenerating recovery
  codes) asks you to confirm with sudo, which means re-authenticating. Sudo lasts
  10 minutes and honours the enabled sign-in methods.
- **Lockout.** After 5 failed attempts you see "Too many attempts. Try again in 15
  minutes." and sign-in is refused until the 15 minutes pass.

### IP allowlist and break-glass

The allowlist (IP addresses or CIDR ranges, for example `203.0.113.0/24`) has two scopes:

- **Whole panel:** requests from other IPs get no access at all.
- **Sensitive actions only:** anyone can sign in, but sensitive actions are refused
  from other IPs.

An empty allowlist means everyone is allowed, and the owner sees a banner. A change
that would block your own IP asks you to type a confirmation first. Deploy hooks
(`/hooks/*`) are exempt from the allowlist; they arrive in a later milestone and
every `/hooks/*` path answers 404 in M0b. `/api/health` is behind the whole-panel
allowlist like everything else, so a local probe from `127.0.0.1` needs that address
on the list.

#### Behind a reverse proxy

AIO Ops takes the client address from `X-Forwarded-For` only when the request comes
from an address in `trusted_proxies` (config file, for example
`trusted_proxies = ["127.0.0.1/32"]`). The proxy must send that header, or every visitor
looks like the proxy (`127.0.0.1`): "allow my current address" would then allow
everyone, and all visitors would share one lockout and one rate limit. With nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8484;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Setup and the Security page warn you when the address they see is loopback or a
trusted proxy.

If you are locked out, use break-glass. Run these as root over SSH on the server.
They work while the server runs and change the database directly:

```sh
sudo aio-ops allowlist add 203.0.113.7 --note "home"   # let an IP back in
sudo aio-ops allowlist list
sudo aio-ops allowlist remove 203.0.113.7              # an entry, a range or its id
sudo aio-ops user list
sudo aio-ops user reset-passkeys alice
```

`aio-ops user reset-passkeys <user>` prints a single-use enrolment link, valid for
30 minutes (a newer link replaces it). It removes the user's passkeys, signs out
every session and deletes the recovery codes. The password and TOTP stay as they
are. The enrolment page registers a new passkey and issues new recovery codes.

The **recovery kit** is a text file you download during setup. It holds the panel
URL, your username, the 10 recovery codes and the two break-glass commands above
(`aio-ops allowlist add` and `aio-ops user reset-passkeys`). Keep it somewhere
safe and offline.

### Users and roles

Owners manage people on the **Users** screen. Operators and Viewers do not see it in the
navigation, and the API refuses them (403, "Only an owner can do this.").

| Action | Owner | Operator | Viewer |
|---|---|---|---|
| View dashboard shell, own sessions | yes | yes | yes |
| View audit log | yes | yes | yes |
| Export audit log | yes (sudo) | yes (sudo) | yes (sudo) |
| Users, invites, roles | yes (sudo) | no | no |
| Allowlist, sign-in settings | yes (sudo) | no | no |
| Manage own passkeys, password and authenticator | yes | yes | yes |

"Sudo" means a fresh confirmation: a passkey check, or password plus code. It lasts 10 minutes.
Every owner action on other users asks for it when it has lapsed. Listing users and invites
needs the Owner role only.

- **Inviting.** Choose Invite user, pick the role (Operator or Viewer) and, optionally,
  an email to remember who it is for. AIO Ops sends no email in M0. The invite link,
  for example `https://ops.example.com/invite?token=...`, is shown once: copy it then, because
  it cannot be shown again. It works once and expires after 48 hours. An owner can revoke an
  open invite from the Invites list. An expired link shows "This invite has expired. Ask for a new one."
- **Accepting.** The invitee opens the link, chooses a username and a display name, then
  registers a passkey, or sets a password (12 characters or more) and an authenticator
  app. They save 10 recovery codes and are signed in. The invite page follows the IP
  allowlist like sign-in does, and only offers the sign-in methods the owner has turned on.
- **Last owner.** The last enabled owner cannot be demoted, disabled or removed:
  "There must be at least one owner." Make another person an owner first.
  You also cannot disable or remove your own account.
- **Changing a role** signs that person out everywhere, so the new role applies at their next sign-in.
- **Disable, enable, remove, sign out.** From a user's actions menu an owner can
  disable an account (it ends all their sessions and refuses sign-in until enabled again),
  sign them out everywhere, or remove them. Removing deletes the account and its sessions, and asks
  you to type the username to confirm. A person who has not finished accepting an invite
  cannot have their role or status changed until they do (revoke the invite instead). Each of these actions is written to the audit log.

### Audit log

The **Audit log** screen is open to every role. It is an append-only, hash-chained log:
each entry includes the hash of the one before it, so editing, deleting or inserting a past entry
is detectable.

- **What is recorded.** Sign-ins, failures and lockouts, sudo confirmations, sign-out,
  recovery-code use, passkey, password and authenticator changes, setup steps, user, role and invite
  changes, allowlist and sign-in method changes, blocked requests, server start, audit
  exports and pruning. Each entry has the time, actor (a username, `system`, `cli` or
  anonymous), source IP, action, target and result (OK, Denied or Error). Passwords, codes, tokens and invite
  links are never written to it.
- **Filters.** Categories (Sign-in, Account, Users, Security, Setup, System), actor, and
  a time range (last 24 hours, 7 days, 30 days or all time). Expand a row to see its summary and entry hash.
- **Verify chain.** Recomputes every hash from the oldest kept entry. When it passes, the
  header shows the number of entries checked. When it fails you see "Chain broken at entry #N.
  Entries from there on can't be trusted." N is the first entry that does not match: that entry,
  or one before it, was changed, removed or inserted outside AIO Ops. `sudo aio-ops audit verify` does the same check from the server.
- **Export.** Export JSON or Export CSV downloads the entries that match the current filters.
  It needs sudo, for every role, and is itself recorded.
  - **JSON** holds every field exactly as stored, with the hashes in hex, so you can verify it yourself.
  - **CSV** is made for spreadsheets: a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage
    return gets a leading `'` so it is read as text, never as a formula. Remove the `'` if you need the exact text.
  - An export is streamed: a CSV cut off by a server error has no end marker (a JSON one
    loses its closing `]`), so check the last `seq` against the log before relying on it.
- **Retention.** Entries are kept 365 days. A daily job (the first run is about a minute after
  the server starts) deletes older entries and writes an `audit.pruned` entry that
  names the new first entry as an anchor, so verification keeps working: it then starts at the
  anchor and says so. To keep entries longer (here 730 days), run this on the server;
  it takes effect at the next daily run or server restart. The allowed range is 1 to 36500 days: a larger number is read as 36500, and a value below 1 or not a number is read as 365:

```sh
sudo sqlite3 /var/lib/aio-ops/aio-ops.db "INSERT OR REPLACE INTO settings(key,value) VALUES('audit_retention_days','730')"
```

### CLI reference

| Command | What it does |
|---|---|
| `aio-ops version` | Print the version. |
| `aio-ops server [--config <CONFIG>]` | Run the web server. |
| `aio-ops agent [--config <CONFIG>]` | Run the privileged root agent. |
| `aio-ops setup-token [--config <CONFIG>]` | Print a fresh first-run setup link (30 minutes, replaces the earlier link, refuses once setup is done). |
| `aio-ops allowlist add <IP_OR_CIDR> [--note <NOTE>] [--config <CONFIG>]` | Add an IP address or CIDR range to the allowlist (note at most 200 characters). |
| `aio-ops allowlist list [--config <CONFIG>]` | List the allowlist. |
| `aio-ops allowlist remove <IP_OR_CIDR_OR_ID> [--config <CONFIG>]` | Remove an entry, a range or an entry id. Removing the last entry opens the panel to every IP. |
| `aio-ops user list [--config <CONFIG>]` | List users. |
| `aio-ops user reset-passkeys <USERNAME> [--config <CONFIG>]` | Reset a user's passkeys and print a single-use enrolment link (30 minutes). |
| `aio-ops audit verify [--config <CONFIG>]` | Check the audit log's hash chain. Read only, writes no entry. Exits 0 when intact, 1 when broken ("Audit chain broken at entry #N ..."). |
| `aio-ops audit export --format <json\|csv> [--config <CONFIG>]` | Write the whole log to stdout. Not filtered, needs no sudo, and is recorded in the audit log. |

`setup-token`, `allowlist`, `user` and `audit` are break-glass commands: run them as root on the server. They work while the server runs.

## Architecture

- **One binary, two roles.** `aio-ops-server` runs as an unprivileged user and
  serves the UI, API and scheduler. `aio-ops-agent` runs as root and exposes a narrow,
  typed API on a Unix socket, checked against an allowlist of operations. A compromised
  web side gets only that API, not a root shell.
- **Embedded everything.** SQLite (WAL, nightly self-backup) and the web UI are in the binary.
- **Managed apps keep running** if AIO Ops crashes or restarts; they are systemd- or Docker-supervised.
- **Targets:** idle RSS under 60 MB and CPU under 1%, UI first load under 300 KB gzipped,
  API p95 under 100 ms, cold start under 1 s, static binary under 40 MB.
- **Scale:** one host, up to 100 apps, 200 monitors and 50 backup plans.
- **Platforms:** Linux x86_64 and arm64 (Debian 12+, Ubuntu 22.04+, RHEL 9+, Alpine).

## Roadmap

| Milestone | Scope |
|---|---|
| **M0 Foundation** (in progress) | Single binary with server and root agent, SQLite, setup token, passkeys (one required, second optional), recovery codes, IP allowlist, password + TOTP, sessions, sudo mode, roles, invites, audit log, UI shell, CI, first release |
| **M1 Observe** | Host metrics, containers, systemd services, cron discovery and wrapper, local logs with parsing, uptime monitors, alerts and channels |
| **M2 Run & deploy** | Adopt compose apps, deploy hooks, registry watch, rollback, native process apps, domains, managed nginx, ACME |
| **M3 Vault & connectors** | Vault, env compare, delivery (tmpfs, `*_FILE`), `env pull` and `aio-ops run`, Vercel / GitHub / Supabase connectors, rotate everywhere |
| **M4 Backups** | Plans, multiple destinations and accounts, restic-format repositories, restore and restore tests, coverage view |
| **Later** | Central log ingest, runtime config endpoint, built-in proxy, multi-server agents |

## Non-goals

- Managing more than one server (multi-server agents are planned for a later version).
- Building images or code on the server.
- Per-pull-request preview deployments (planned later).
- Kubernetes, Docker Swarm or Nomad.
- Windows or macOS hosts.
- Being a mail, DNS or VPN server.
- A general-purpose secrets manager for organisations (no SSO groups, secret leasing
  or dynamic database credentials).

## Build

```sh
export CARGO_TARGET_DIR=$HOME/.cache/aio-ops/target   # optional
make fmt lint test
cargo run -p aio-ops -- version
```

<!-- >>> M0d -->
<!-- <<< M0d -->

<!-- >>> M1 -->
## Metrics

The server samples the host every 10 seconds (every 30 seconds while its memory
guard is active) and shows the results on the Overview (`/`) and Metrics
(`/metrics`) pages. It collects:

- **CPU:** total, iowait, steal and per core, plus the 1, 5 and 15 minute load
  averages. These come from `/proc`, which the server reads without root.
- **Memory:** used, used %, cache and swap used.
- **Network:** receive and transmit rates per interface.
- **Disk I/O:** read and write rates per block device.
- **Temperatures:** sampled once a minute.
- **The panel's own use:** server RSS and CPU, and the agent's RSS.
- **Disk usage:** used, total, used % and inodes % per mount, once a minute. The
  root agent reports these (`DiskUsage`), because the server's sandbox hides
  some mounts. A mount over 90 % used, or forecast to fill within 30 days, is
  flagged "Near full".

**Ranges.** The charts offer 1h, 24h, 7d and 30d:

| Range | Data |
|---|---|
| 1h | 10 s samples. They are taken every 10 s but stored each minute, so the chart trails by up to a minute |
| 24h and 7d | 1 minute averages |
| 30d | 1 hour averages |

If retention is shorter than the range, the chart falls back to the next coarser
resolution. Live refresh pauses while the tab is hidden and after 15 minutes
without input. Its requests carry `X-AIO-Background: 1`, so they never extend
a session.

**Retention.** Defaults are kept as follows, and the owner can change them in
**Metrics → Keep metrics**:

| Data | Default | Allowed |
|---|---|---|
| 10 s samples | 24 hours | 1 to 72 hours |
| 1 minute averages | 7 days | 1 to 30 days |
| 1 hour averages | 90 days | 7 to 730 days |

Saving needs a fresh sudo confirmation and writes the `settings.metrics_updated`
audit row. The values are stored as the `metrics.retention` setting, and
`config.toml` has no key for them.

**Storage.** Samples live in their own SQLite file, `metrics.db`, in the data
directory (default `/var/lib/aio-ops/metrics.db`), as packed float chunks, apart
from the main `aio-ops.db`. They are observations, not audited records, and can
be rebuilt. Design constraint: M4 backups must exclude `metrics.db` and copy
only the main database, the config and the local key. At the default
retention, 150 series need about 27 MB of packed samples, inside the 50 MB
budget.

**Budgets.** `scripts/budgets.d/m1.sh` is sourced by `budgets.sh` after the M0
checks. It relies on the inherited `SERVER_PID` (the still-running idle release
server), `report`, `TMP` and `FAILED`. Limits: idle RSS at most the M0 baseline
of 10138 kB plus 25 MB (capped at 60 MB), and CPU at most 1 % of one core over
60 s (`AIO_OPS_M1_CPU_WINDOW_S`). The 50 MB size check lives in
`crates/metrics/tests/query.rs`.
<!-- <<< M1 -->

<!-- >>> M2 -->
<!-- <<< M2 -->

<!-- >>> M3 -->
### Vault setup and recovery

The Vault keeps project secrets and settings encrypted in the database. Its root
key is an **unlock key** that lives outside the data directory, as a systemd
credential.

**Setup.** `install.sh` creates the unlock key on a new install. On a server
upgraded from an earlier version, the Vault screen shows "Not set up". Run this
once on the server:

```sh
sudo aio-ops vault init
```

It writes the key to `/etc/credstore.encrypted/aio-ops-vault`, encrypted by
`systemd-creds`. When systemd cannot encrypt it, the key goes to
`/etc/credstore/aio-ops-vault` instead (root only, mode 0400). The command then
installs the unit drop-in and restarts the server. Plain `vault init` never
replaces an existing key. Outside systemd, set `vault.unlock_key_file` in the config. The file
must be outside `data_dir`, exactly 32 bytes, and readable by its owner only.
`aio-ops vault status` shows the Vault's state.

**Recovery kit.** Before the first secret is saved, the owner downloads the
recovery kit from the Vault screen. This needs sudo and a passkey confirmation.
The kit is shown once: put it in a password manager or on paper, and keep it
offline. **Without the kit, a lost server or a lost unlock key loses every
secret**, because nothing else can open the Vault.

**Recover on a new server.** Restore the database, stop the server, then enter
the kit when asked (it is read with echo off):

```sh
sudo systemctl stop aio-ops-server
sudo aio-ops vault recover
sudo systemctl start aio-ops-server
```

**Rotate the unlock key.** `sudo aio-ops vault init --rotate-unlock` replaces
the key and rewraps the Vault's keys under the new one. It refuses until the
recovery kit has been downloaded.

**What the Vault protects.** Values are encrypted at rest and travel over TLS.
They are delivered on this server: the server decrypts a value to deliver it,
so this is not client-to-app end-to-end encryption.

| Threat | Covered |
|---|---|
| A stolen database file, WAL, data-directory copy or backup | Yes. Values are encrypted and the unlock key is not in the data directory. |
| An SQL injection or database bug that moves ciphertexts between rows | Yes. Each value is bound to its key, environment and version, so a moved value fails to decrypt. |
| A stolen disk image of a powered-off server | Yes with a TPM-bound credential; partly with the host-key credential. No with the unencrypted fallback key in `/etc/credstore`, which is on the same disk. |
| A compromised web process | Partly. It can read what it can decrypt while the Vault is unlocked. Every reveal is audited. |
| Root on the running server | No. |

Values never appear in logs, audit entries or API answers, except a reveal
(revealable secrets only, audited) and a `plain` setting's value. Log
redaction masks Vault secrets of 8 to 8192 bytes, up to 10,000 values and
1 MiB in total (newest first). Shorter, longer or non-UTF-8 values, and values
beyond those totals, may still appear in app logs.
<!-- <<< M3 -->

<!-- >>> M4 -->
### Backups (M4a: engine and self-backup)

AIO Ops backs up its own state every day at 02:15 UTC: a consistent copy of
`aio-ops.db` (`VACUUM INTO`, never the live file) and `/etc/aio-ops/config.toml`.
`local.key` is left out unless the `backup.self_include_local_key` setting is on.
Each destination holds a restic-format repository, encrypted with one
repository password per instance. The first destination you add also creates
the default local repository at `/var/backups/aio-ops/aio-ops`. Destinations
can be local, S3, SFTP (key file, with the server's full host key line) or
WebDAV. M4a has an API but no screen; the Backups screen comes with M4b.

A backup runs as the `aio-ops-backup` user in a sandboxed transient systemd
unit. It sees only the files it backs up and holds no capability beyond
`CAP_DAC_READ_SEARCH`. The unit is capped at 256 MB `MemoryHigh` and 4 CPUs.
SFTP destinations need the `openssh-client` package. `install.sh` warns when
`ssh` is missing.

```sh
sudo aio-ops backup ls                          # plans, schedule, last run
sudo aio-ops backup run aio-ops-self --wait     # back up now
sudo aio-ops backup snapshots                   # snapshots the server knows of
```

**Recovery.** You need the recovery kit file: it names the repositories and
holds the repository password.
`sudo aio-ops backup recover --kit kit.txt --to /root/restore` restores the
latest snapshot. It needs neither the server nor the agent, and it asks for the
destination's credentials on the terminal. It then prints how to put
`aio-ops.db` back. Plain restic (0.17 or later) works too, with the kit's
password:

```sh
restic -r /var/backups/aio-ops/aio-ops snapshots
restic -r /var/backups/aio-ops/aio-ops restore latest --target /root/restore
```

`--target` must be an empty directory. The database comes back under
`var/lib/aio-ops/self-copy/<job>/aio-ops.db`. Stop the server, copy it to
`/var/lib/aio-ops/aio-ops.db` (owner `aio-ops`) and start the server
again.
<!-- <<< M4 -->

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The "AIO Ops" name and
logo are trademarks and are not licensed under Apache-2.0.

Repository: https://github.com/viswanathanTJ/aio-ops
