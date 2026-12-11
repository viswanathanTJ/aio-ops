#!/usr/bin/env bash
# AIO Ops installer. Run as root:
#   sudo bash install.sh [--version vX.Y.Z] [--from-file TARBALL] [--no-start]
#   sudo bash install.sh --uninstall [--remove-managed]
# Safe to re-run: it never overwrites an existing config or data directory.
set -euo pipefail

REPO="viswanathanTJ/aio-ops"
BIN=/usr/local/bin/aio-ops
CONF_DIR=/etc/aio-ops
DATA_DIR=/var/lib/aio-ops
UNIT_DIR=/etc/systemd/system
SVC_USER=aio-ops
TMP=""

usage() {
	cat <<USAGE
Usage: install.sh [--version vX.Y.Z] [--from-file TARBALL] [--no-start]
       install.sh --uninstall [--remove-managed]

  --version vX.Y.Z   Release tag to install (default: the latest release).
  --from-file FILE   Install a local aio-ops-<ver>-<arch>-linux-musl.tar.gz;
                     a SHA256SUMS file must sit next to it. Nothing is downloaded.
  --no-start         Install files, user and units but do not enable or start them.
  --uninstall        Stop and disable the services, remove the units and the binary.
                     /etc/aio-ops and /var/lib/aio-ops are kept.
  --remove-managed   With --uninstall: also remove what the modules manage
                     (sites, units, certificates) instead of keeping it.

Downloads come from https://github.com/$REPO/releases.
While the repository is private, set GITHUB_TOKEN to a token that can read it;
the release is then fetched through the GitHub API (no jq needed).
USAGE
}

die() {
	echo "install.sh: $*" >&2
	exit 1
}

cleanup() { [ -z "$TMP" ] || rm -rf "$TMP"; }

# asset_id NAME < release.json : print the API id of the release asset NAME.
# In the GitHub API an asset's "id" comes before its "name".
asset_id() {
	sed 's/,/,\n/g' | awk -v want="$1" '
		/"id"[[:space:]]*:/ { id = $0; sub(/.*"id"[[:space:]]*:[[:space:]]*/, "", id); sub(/[^0-9].*/, "", id) }
		/"name"[[:space:]]*:/ { n = $0; sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", n); sub(/".*/, "", n)
			if (n == want && id != "") { print id; exit } }'
}

# tag_name < release.json : print the release tag.
tag_name() {
	sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

api_get() { # api_get URL DEST [ACCEPT]
	local auth=()
	[ -z "${GITHUB_TOKEN:-}" ] || auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
	curl -fsSL ${auth[@]+"${auth[@]}"} -H "Accept: ${3:-application/vnd.github+json}" -o "$2" "$1"
}

# Per-lane install and uninstall hooks (contracts §f.2). Each lane edits only
# the body of its own two functions, between its own markers.
# >>> M0d install
install_m0d() { :; }
# <<< M0d install
# >>> M1 install
install_m1() { :; }
# <<< M1 install
# >>> M2 install
install_m2() { :; }
# <<< M2 install
# >>> M3 install
install_m3() {
	# The vault unlock key as a systemd credential, the same way
	# `aio-ops vault init` makes it: encrypted by systemd-creds when it can
	# (TPM2 and host key, else the host key), otherwise 32 random bytes in
	# /etc/credstore. Root 0400 in a 0700 directory, never replaced once it
	# exists. The key is piped, never held in a shell variable.
	local enc=/etc/credstore.encrypted/aio-ops-vault plain=/etc/credstore/aio-ops-vault
	local dropins="$UNIT_DIR/aio-ops-server.service.d" tmp with_key=host
	# Anything at either path counts, a dangling symlink included (the CLI's
	# rule too): it is never written over.
	if [ -e "$enc" ] || [ -L "$enc" ] || [ -e "$plain" ] || [ -L "$plain" ]; then
		:
	elif [ -f "$CONF_DIR/config.toml" ] && config_vault_key_file "$CONF_DIR/config.toml"; then
		echo "vault.unlock_key_file is set in $CONF_DIR/config.toml; no vault credential was created."
	else
		install -d -m 0700 -o root -g root /etc/credstore.encrypted
		tmp=$(mktemp /etc/credstore.encrypted/.aio-ops-vault.XXXXXX)
		if systemd-creds has-tpm2 >/dev/null 2>&1; then with_key=auto; fi
		if command -v systemd-creds >/dev/null 2>&1 &&
			head -c 32 /dev/urandom | systemd-creds encrypt --name=aio-ops-vault --with-key="$with_key" - - >"$tmp" 2>/dev/null &&
			[ -s "$tmp" ]; then
			chmod 0400 "$tmp"
			mv -f "$tmp" "$enc"
			echo "Created the vault unlock key $enc (encrypted by systemd-creds)."
		else
			rm -f "$tmp"
			rmdir /etc/credstore.encrypted 2>/dev/null || true
			install -d -m 0700 -o root -g root /etc/credstore
			tmp=$(mktemp /etc/credstore/.aio-ops-vault.XXXXXX)
			head -c 32 /dev/urandom >"$tmp"
			[ "$(wc -c <"$tmp")" -eq 32 ] || { rm -f "$tmp"; die "could not create the vault unlock key"; }
			chmod 0400 "$tmp"
			mv -f "$tmp" "$plain"
			echo "Created the vault unlock key $plain (unencrypted: systemd-creds could not encrypt it)."
		fi
	fi
	# Kept identical to deploy/systemd/aio-ops-server.service.d/30-m3-vault.conf.
	cat >"$dropins/30-m3-vault.conf" <<'M3_DROPIN_EOF'
[Service]
LoadCredentialEncrypted=aio-ops-vault
LimitCORE=0
M3_DROPIN_EOF
	chmod 0644 "$dropins/30-m3-vault.conf"
	# LoadCredentialEncrypted= alone refuses an unencrypted file, so a plain
	# key gets its own LoadCredential= line (no reset of the encrypted list,
	# which would drop other drop-ins' credentials). Same rule as the CLI:
	# the encrypted store wins.
	if ! { [ -e "$enc" ] || [ -L "$enc" ]; } && { [ -e "$plain" ] || [ -L "$plain" ]; }; then
		cat >"$dropins/31-m3-vault-plain.conf" <<'M3_PLAIN_EOF'
[Service]
# The vault unlock key is stored unencrypted in /etc/credstore.
LoadCredential=aio-ops-vault:/etc/credstore/aio-ops-vault
M3_PLAIN_EOF
		chmod 0644 "$dropins/31-m3-vault-plain.conf"
	else
		rm -f "$dropins/31-m3-vault-plain.conf"
	fi
}
# <<< M3 install
# >>> M4 install
# Backups (spec M4 §6.3): the worker user, the base dirs and two drop-ins.
# Per-job dirs below the bases are made by the agent, never here.
install_m4() {
	local b_user=aio-ops-backup
	# SFTP destinations run the system ssh client; the other providers do not.
	command -v ssh >/dev/null 2>&1 ||
		echo "Warning: ssh not found; SFTP backup destinations need the openssh-client package." >&2
	getent group "$b_user" >/dev/null 2>&1 || groupadd --system "$b_user"
	if ! getent passwd "$b_user" >/dev/null 2>&1; then
		local nologin=/usr/sbin/nologin
		[ -x "$nologin" ] || nologin=/sbin/nologin
		[ -x "$nologin" ] || nologin=/bin/false
		useradd --system --gid "$b_user" --no-create-home --home-dir /nonexistent --shell "$nologin" "$b_user"
	fi
	install -d -m 0711 -o root -g root "$DATA_DIR/spool" "$DATA_DIR/restore" "$DATA_DIR/self-copy" /var/backups/aio-ops
	install -d -m 0755 -o root -g root /var/cache/aio-ops
	install -d -m 0700 -o "$b_user" -g "$b_user" /var/cache/aio-ops/backup
	# Kept identical to deploy/systemd/ by deploy/test/install-test.sh.
	cat >"$UNIT_DIR/aio-ops-agent.service.d/40-m4-backup.conf" <<'M4_AGENT_EOF'
# M4 backups (spec §6.3): the agent makes per-job dirs under these bases and
# the local repositories. Written by install.sh (install_m4).
[Service]
ReadWritePaths=-/var/lib/aio-ops/spool -/var/lib/aio-ops/restore -/var/lib/aio-ops/self-copy -/var/backups/aio-ops -/var/cache/aio-ops
M4_AGENT_EOF
	cat >"$UNIT_DIR/aio-ops-server.service.d/40-m4-backup.conf" <<'M4_SERVER_EOF'
# M4 backups (spec §6.3): the server writes the self-backup copy, holds the
# worker socket /run/aio-ops-server/backup.sock and gives it the group of
# the worker user. Written by install.sh (install_m4).
[Service]
ReadWritePaths=-/var/lib/aio-ops/self-copy
RuntimeDirectory=aio-ops-server
SupplementaryGroups=aio-ops-backup
M4_SERVER_EOF
	chmod 0644 "$UNIT_DIR/aio-ops-agent.service.d/40-m4-backup.conf" "$UNIT_DIR/aio-ops-server.service.d/40-m4-backup.conf"
}
# <<< M4 install

# >>> M0d uninstall
uninstall_m0d() { :; }
# <<< M0d uninstall
# >>> M1 uninstall
uninstall_m1() { :; }
# <<< M1 uninstall
# >>> M2 uninstall
uninstall_m2() { :; }
# <<< M2 uninstall
# >>> M3 uninstall
uninstall_m3() {
	# The drop-ins go; the unlock key stays: without it (or the recovery kit)
	# the vault cannot be opened again.
	rm -f "$UNIT_DIR/aio-ops-server.service.d/30-m3-vault.conf" "$UNIT_DIR/aio-ops-server.service.d/31-m3-vault-plain.conf"
	local f
	for f in /etc/credstore.encrypted/aio-ops-vault /etc/credstore/aio-ops-vault; do
		if [ -e "$f" ] || [ -L "$f" ]; then
			echo "Kept $f: delete it only if you have your recovery kit."
		fi
	done
}
# <<< M3 uninstall
# >>> M4 uninstall
# Removes both drop-ins. The aio-ops-backup user goes only with
# --remove-managed: local repositories it owns stay under /var/backups/aio-ops.
# Safe to run again; under the caller's ERR trap every command must succeed.
uninstall_m4() {
	# The user first: userdel fails while a worker still runs, and then
	# nothing has been removed yet.
	if [ "$REMOVE_MANAGED" -eq 1 ] && getent passwd aio-ops-backup >/dev/null 2>&1; then
		userdel aio-ops-backup
	fi
	if [ "$REMOVE_MANAGED" -eq 1 ] && getent group aio-ops-backup >/dev/null 2>&1; then
		groupdel aio-ops-backup
	fi
	rm -f "$UNIT_DIR/aio-ops-agent.service.d/40-m4-backup.conf" "$UNIT_DIR/aio-ops-server.service.d/40-m4-backup.conf"
}
# <<< M4 uninstall

main() {
	local VERSION="" FROM_FILE="" START=1 UNINSTALL=0
	# Read by the lane uninstall hooks (contracts §f.2): 1 = remove managed
	# sites, units and certificates too.
	REMOVE_MANAGED=0
	while [ $# -gt 0 ]; do
		case "$1" in
		--version) [ $# -ge 2 ] || die "--version needs a value"; VERSION=$2; shift 2 ;;
		--from-file) [ $# -ge 2 ] || die "--from-file needs a value"; FROM_FILE=$2; shift 2 ;;
		--no-start) START=0; shift ;;
		--uninstall) UNINSTALL=1; shift ;;
		--remove-managed) REMOVE_MANAGED=1; shift ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "unknown argument: $1" ;;
		esac
	done

	[ "$REMOVE_MANAGED" -eq 0 ] || [ "$UNINSTALL" -eq 1 ] || die "--remove-managed is only valid with --uninstall"
	export REMOVE_MANAGED

	[ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo bash install.sh)"

	if [ "$UNINSTALL" -eq 1 ]; then
		[ -z "$VERSION" ] && [ -z "$FROM_FILE" ] || die "--uninstall cannot be combined with --version or --from-file"
		uninstall
		return 0
	fi

	local ARCH
	case "$(uname -m)" in
	x86_64 | amd64) ARCH=x86_64 ;;
	aarch64 | arm64) ARCH=aarch64 ;;
	*) die "unsupported architecture: $(uname -m)" ;;
	esac

	local tool need="sha256sum tar install getent groupadd useradd mktemp"
	[ "$START" -eq 0 ] || need="$need systemctl"
	[ -n "$FROM_FILE" ] || need="$need curl"
	for tool in $need; do
		command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
	done

	TMP=$(mktemp -d)
	trap cleanup EXIT
	trap 'cleanup; exit 130' INT TERM

	local TARBALL
	if [ -n "$FROM_FILE" ]; then
		[ -f "$FROM_FILE" ] || die "no such file: $FROM_FILE"
		local src_dir
		src_dir=$(cd "$(dirname "$FROM_FILE")" && pwd)
		TARBALL=$(basename "$FROM_FILE")
		[ -f "$src_dir/SHA256SUMS" ] || die "SHA256SUMS not found next to $FROM_FILE"
		cp "$src_dir/$TARBALL" "$TMP/$TARBALL"
		cp "$src_dir/SHA256SUMS" "$TMP/SHA256SUMS"
	else
		local rel_json=""
		if [ -n "$VERSION" ]; then
			case "$VERSION" in v[0-9]*) ;; *) die "version must look like v1.2.3, got: $VERSION" ;; esac
		fi
		if [ -n "${GITHUB_TOKEN:-}" ] || [ -z "$VERSION" ]; then
			local api="https://api.github.com/repos/$REPO/releases"
			if [ -n "$VERSION" ]; then api="$api/tags/$VERSION"; else api="$api/latest"; fi
			rel_json="$TMP/release.json"
			api_get "$api" "$rel_json" || die "could not look up the release (private repo? set GITHUB_TOKEN)"
		fi
		if [ -z "$VERSION" ]; then
			VERSION=$(tag_name <"$rel_json")
			[ -n "$VERSION" ] || die "could not read the latest release tag"
			case "$VERSION" in v[0-9]*) ;; *) die "unexpected release tag: $VERSION" ;; esac
		fi
		TARBALL="aio-ops-$VERSION-$ARCH-linux-musl.tar.gz"
		echo "Downloading $TARBALL"
		if [ -n "${GITHUB_TOKEN:-}" ]; then
			local name id
			for name in "$TARBALL" SHA256SUMS; do
				id=$(asset_id "$name" <"$rel_json")
				[ -n "$id" ] || die "release $VERSION has no asset $name"
				api_get "https://api.github.com/repos/$REPO/releases/assets/$id" "$TMP/$name" application/octet-stream ||
					die "download failed: $name"
			done
		else
			local base="https://github.com/$REPO/releases/download/$VERSION"
			api_get "$base/$TARBALL" "$TMP/$TARBALL" "*/*" || die "download failed: $base/$TARBALL"
			api_get "$base/SHA256SUMS" "$TMP/SHA256SUMS" "*/*" || die "download failed: $base/SHA256SUMS"
		fi
	fi

	# Verify before touching the system.
	(
		cd "$TMP"
		grep -E -- "[[:space:]]\*?$TARBALL\$" SHA256SUMS >SHA256SUMS.one ||
			{ echo "install.sh: $TARBALL is not listed in SHA256SUMS" >&2; exit 1; }
		sha256sum -c SHA256SUMS.one >/dev/null 2>&1 ||
			{ echo "install.sh: checksum mismatch for $TARBALL; nothing was installed" >&2; exit 1; }
	) || exit 1
	echo "Checksum OK"

	mkdir "$TMP/x"
	tar -xzf "$TMP/$TARBALL" -C "$TMP/x"
	[ -f "$TMP/x/aio-ops" ] || die "tarball does not contain aio-ops"

	install -m 0755 -o root -g root "$TMP/x/aio-ops" "$BIN"

	getent group "$SVC_USER" >/dev/null 2>&1 || groupadd --system "$SVC_USER"
	if ! getent passwd "$SVC_USER" >/dev/null 2>&1; then
		local nologin=/usr/sbin/nologin
		[ -x "$nologin" ] || nologin=/sbin/nologin
		[ -x "$nologin" ] || nologin=/bin/false
		useradd --system --gid "$SVC_USER" --no-create-home --home-dir /nonexistent --shell "$nologin" "$SVC_USER"
	fi

	install -d -m 0755 -o root -g root "$CONF_DIR"
	if [ ! -e "$CONF_DIR/config.toml" ]; then
		cat >"$CONF_DIR/config.toml" <<'CONFIG_EOF'
# AIO Ops configuration. Every key is optional; AIO_OPS_* environment
# variables override this file.

# Address the web server listens on. Put a TLS reverse proxy in front of it.
listen = "127.0.0.1:8484"

# The public HTTPS URL users open in the browser (used for passkeys and links).
public_url = "https://ops.example.com"

# Where the database and keys live.
data_dir = "/var/lib/aio-ops"

# Unix socket of the root agent.
agent_socket = "/run/aio-ops/agent.sock"

# The unprivileged user the web server runs as; the agent only accepts it (and root).
server_user = "aio-ops"

# Addresses of reverse proxies whose X-Forwarded-For header is trusted.
trusted_proxies = ["127.0.0.1/32"]

# Let the root agent deploy process apps that run as root. The agent also needs
# the owner's sudo confirmation on each request.
# allow_root_apps = false

# Directories the root agent may touch. Anything outside is refused. Edit this
# file as root and restart the agent to change them.
# [agent]
# Where log files may be read from.
# log_roots = ["/var/log"]
# Where an env file may be imported from.
# env_import_roots = ["/opt", "/srv"]
# Where a backup source may live.
# backup_roots = ["/srv", "/opt", "/home", "/var/www", "/var/backups", "/etc/nginx", "/etc/letsencrypt", "/var/lib/docker/volumes"]
# The only places a local backup destination may live.
# local_repo_roots = ["/var/backups/aio-ops"]
# Containers the agent never execs into or restores into.
# backup_protected_containers = []

# [vault]
# File holding the 32-byte key that unlocks the vault at start. Keep it outside
# data_dir, readable by its owner only.
# unlock_key_file = "/etc/aio-ops/vault.key"
CONFIG_EOF
		chmod 0644 "$CONF_DIR/config.toml"
	fi
	install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR"

	# Lane steps run after the M0 steps and before the units are written; the
	# drop-in directories exist first so a lane can write into them.
	install -d -m 0755 -o root -g root "$UNIT_DIR/aio-ops-agent.service.d" "$UNIT_DIR/aio-ops-server.service.d"
	install_m0d
	install_m1
	install_m2
	install_m3
	install_m4

	# Units (kept identical to deploy/systemd/ by deploy/test/install-test.sh).
	cat >"$UNIT_DIR/aio-ops-agent.service" <<'UNIT_EOF'
[Unit]
Description=AIO Ops root agent
Documentation=https://github.com/viswanathanTJ/aio-ops
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/aio-ops agent --config /etc/aio-ops/config.toml
RuntimeDirectory=aio-ops
RuntimeDirectoryMode=0755
ProtectSystem=strict
ReadWritePaths=-/var/lib/aio-ops
NoNewPrivileges=yes
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT_EOF
	cat >"$UNIT_DIR/aio-ops-server.service" <<'UNIT_EOF'
[Unit]
Description=AIO Ops web server
Documentation=https://github.com/viswanathanTJ/aio-ops
After=network.target aio-ops-agent.service
Wants=aio-ops-agent.service

[Service]
Type=simple
User=aio-ops
Group=aio-ops
ExecStart=/usr/local/bin/aio-ops server --config /etc/aio-ops/config.toml
StateDirectory=aio-ops
StateDirectoryMode=0700
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT_EOF
	chmod 0644 "$UNIT_DIR/aio-ops-agent.service" "$UNIT_DIR/aio-ops-server.service"

	if [ "$START" -eq 1 ] && config_has_placeholder_url "$CONF_DIR/config.toml"; then
		# The public URL becomes the passkey origin and setup link; starting
		# with the placeholder would bake in a wrong one.
		systemctl daemon-reload
		# Checking the server unit alone is enough: it Wants the agent, so a
		# running install has both, and a fresh install has neither.
		if systemctl is-active --quiet aio-ops-server.service; then
			# An upgrade of a running install: the new binary must run.
			systemctl restart aio-ops-agent.service aio-ops-server.service
			echo "Restarted the running services onto the new binary."
			echo "Warning: public_url in $CONF_DIR/config.toml is still ops.example.com; the services were not enabled again."
		else
			echo "Warning: public_url in $CONF_DIR/config.toml is still ops.example.com; no services were enabled or started."
		fi
		echo "Edit $CONF_DIR/config.toml, then run:"
		echo "  systemctl enable --now aio-ops-agent.service aio-ops-server.service"
	elif [ "$START" -eq 1 ]; then
		systemctl daemon-reload
		systemctl enable aio-ops-agent.service aio-ops-server.service
		# restart (not just start) so an upgrade runs the new binary
		systemctl restart aio-ops-agent.service aio-ops-server.service
	else
		echo "Skipping service start (--no-start)."
	fi

	echo "Installed $BIN"
	echo "Find your setup link with: journalctl -u aio-ops-server -n 50"
}

# --uninstall: lane hooks first (any failure aborts, nothing else is touched),
# then stop and disable the units and remove the units and the binary. The
# config and data directories and the service user stay.
uninstall() {
	# Each hook is called bare so set -e applies inside it (a `|| die` would
	# switch set -e off for the whole hook body). The ERR trap, inherited by
	# functions through set -E, turns any failing command into an abort.
	local hook=""
	set -E
	trap 'die "$hook failed; nothing was removed"' ERR
	for hook in uninstall_m0d uninstall_m1 uninstall_m2 uninstall_m3 uninstall_m4; do
		"$hook"
	done
	trap - ERR
	set +E

	if command -v systemctl >/dev/null 2>&1; then
		# The server first: it Wants the agent. Each unit on its own, so a unit
		# that was never loaded (or a failure on one) does not skip the other.
		systemctl disable --now aio-ops-server.service >/dev/null 2>&1 || true
		systemctl disable --now aio-ops-agent.service >/dev/null 2>&1 || true
	fi
	rm -f "$UNIT_DIR/aio-ops-agent.service" "$UNIT_DIR/aio-ops-server.service" "$BIN"
	# Drop-in directories go only when the lane hooks left them empty.
	rmdir "$UNIT_DIR/aio-ops-agent.service.d" "$UNIT_DIR/aio-ops-server.service.d" 2>/dev/null || true
	if command -v systemctl >/dev/null 2>&1; then
		systemctl daemon-reload >/dev/null 2>&1 || true
	fi
	echo "Removed the units and $BIN."
	echo "Kept $CONF_DIR and $DATA_DIR (and the $SVC_USER user); delete them by hand if you no longer need them."
}

# True when the config sets unlock_key_file in its [vault] table (or as a
# dotted vault.unlock_key_file key at the top level), the way the server
# reads it; comments and other tables are ignored.
config_vault_key_file() {
	awk '
		{ sub(/#.*/, "") }
		/^[[:space:]]*\[/ { t = $0; gsub(/[[:space:]]/, "", t); in_vault = (t == "[vault]"); in_table = 1; next }
		in_vault && /^[[:space:]]*unlock_key_file[[:space:]]*=/ { found = 1 }
		!in_table && /^[[:space:]]*vault\.unlock_key_file[[:space:]]*=/ { found = 1 }
		END { exit found ? 0 : 1 }
	' "$1"
}

# True when the config's public_url is still the shipped placeholder host.
config_has_placeholder_url() {
	grep -Eq '^[[:space:]]*public_url[[:space:]]*=[[:space:]]*"[^"]*ops\.example\.com' "$1"
}

# Tests source this file for the helper functions only.
if [ -n "${AIO_OPS_INSTALL_LIB_ONLY:-}" ]; then
	return 0 2>/dev/null || exit 0
fi
main "$@"
