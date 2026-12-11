// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! `aio-ops backup recover`: disaster recovery that needs neither the server
//! nor the agent (spec M4 §10). It reads the recovery kit, asks for the
//! destination's credentials on the terminal (never argv), opens the
//! repository in process with `RusticEngine` and restores a self-backup
//! snapshot into an empty directory. It runs as the invoking user (root on a
//! server) and opens no database, so it does not go through `run_command`.
//!
//! SFTP needs the engine's ssh environment from process start (ruling
//! R-SFTP), so for an SFTP destination the command re-execs itself once
//! with that environment and a hidden `--ssh-work-dir`, before any prompt
//! or thread (as the backup worker's entry does).

use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aio_ops_backup::SELF_PLAN_ID;
use aio_ops_backup_engine::{
    DestinationConfig, EngineError, Progress, RepoEngine, RusticEngine, SnapshotInfo,
};
use aio_ops_proto::secret::SecretString;
use zeroize::Zeroizing;

use super::kit::{self, Kit, KitDestination, Location};

/// The hidden flag the SFTP re-exec adds; its value is the work dir.
pub const SSH_WORK_DIR_FLAG: &str = "--ssh-work-dir";

/// What `recover` was asked to do.
#[derive(Debug, Clone)]
pub struct RecoverArgs {
    /// The recovery kit file.
    pub kit: PathBuf,
    /// The destination label; needed when the kit lists several.
    pub destination: Option<String>,
    /// `latest` or a snapshot id (at least 8 hex characters).
    pub snapshot: String,
    /// An empty or new directory.
    pub to: PathBuf,
}

/// Asks the operator for credentials.
pub trait Prompter {
    /// A secret, without echo.
    ///
    /// # Errors
    /// When the terminal cannot be read.
    fn hidden(&mut self, prompt: &str) -> io::Result<SecretString>;
    /// A plain line (a file path, a host key), echoed.
    ///
    /// # Errors
    /// When stdin cannot be read.
    fn line(&mut self, prompt: &str) -> io::Result<String>;
}

/// Prompts on the controlling terminal (hidden input with `rpassword`).
#[derive(Debug, Default)]
pub struct TtyPrompter;

impl Prompter for TtyPrompter {
    fn hidden(&mut self, prompt: &str) -> io::Result<SecretString> {
        rpassword::prompt_password(prompt).map(SecretString::from)
    }

    fn line(&mut self, prompt: &str) -> io::Result<String> {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let mut s = String::new();
        io::stdin().lock().read_line(&mut s)?;
        Ok(s.trim().to_owned())
    }
}

/// Why `recover` stopped. Messages never hold a credential or the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverError {
    /// The input was not acceptable (exit 2).
    Usage(String),
    /// The recovery failed (exit 1).
    Failed(String),
}

impl RecoverError {
    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Usage(_) => ExitCode::from(2),
            Self::Failed(_) => ExitCode::from(1),
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Usage(m) | Self::Failed(m) => m,
        }
    }
}

fn usage(m: impl Into<String>) -> RecoverError {
    RecoverError::Usage(m.into())
}

fn failed(m: impl Into<String>) -> RecoverError {
    RecoverError::Failed(m.into())
}

/// True when this process must re-exec itself with the ssh environment
/// before it can reach the destination.
#[must_use]
pub fn needs_ssh_env(provider: &str, ssh_env_set: bool) -> bool {
    provider == "sftp" && !ssh_env_set
}

// ---------------------------------------------------------------- inputs

/// Refuses a `--to` that is not new or our own empty directory, or whose
/// parent others could change ([`super::target`]).
fn check_target(to: &Path) -> Result<(), RecoverError> {
    super::target::check(to)
}

fn check_snapshot_arg(s: &str) -> Result<(), RecoverError> {
    let ok =
        s == "latest" || ((8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        Ok(())
    } else {
        Err(usage(
            "--snapshot takes `latest` or a snapshot id (8 to 64 hex characters)",
        ))
    }
}

fn read_kit(path: &Path) -> Result<Kit, RecoverError> {
    let text = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| usage(format!("cannot read the kit {}: {e}", path.display())))?,
    );
    kit::parse(&text).map_err(|e| usage(format!("the kit {} is not valid: {e}", path.display())))
}

fn choose(kit: &Kit, wanted: Option<&str>) -> Result<KitDestination, RecoverError> {
    let labels = || {
        kit.destinations
            .iter()
            .map(|d| d.label.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match wanted {
        Some(label) => kit
            .destinations
            .iter()
            .find(|d| d.label == label)
            .cloned()
            .ok_or_else(|| {
                usage(format!(
                    "the kit has no destination named {label}; it lists: {}",
                    labels()
                ))
            }),
        None if kit.destinations.len() == 1 => Ok(kit.destinations[0].clone()),
        None => Err(usage(format!(
            "the kit lists {} destinations; choose one with --destination <label>: {}",
            kit.destinations.len(),
            labels()
        ))),
    }
}

/// Checks the arguments and the kit, and picks the destination. Prompts
/// for nothing.
///
/// # Errors
/// `Usage` for a non-empty `--to`, a bad `--snapshot`, an unreadable or
/// invalid kit, or an unknown or ambiguous destination.
pub fn plan(args: &RecoverArgs) -> Result<(Kit, KitDestination), RecoverError> {
    check_target(&args.to)?;
    check_snapshot_arg(&args.snapshot)?;
    let kit = read_kit(&args.kit)?;
    let dest = choose(&kit, args.destination.as_deref())?;
    Ok((kit, dest))
}

fn ask_hidden(p: &mut dyn Prompter, prompt: &str) -> Result<SecretString, RecoverError> {
    let v = p
        .hidden(prompt)
        .map_err(|e| failed(format!("cannot read from the terminal: {e}")))?;
    if v.expose().is_empty() {
        return Err(usage("an empty answer; nothing was restored"));
    }
    Ok(v)
}

fn ask_line(p: &mut dyn Prompter, prompt: &str) -> Result<String, RecoverError> {
    let v = p
        .line(prompt)
        .map_err(|e| failed(format!("cannot read from the terminal: {e}")))?;
    if v.is_empty() {
        return Err(usage("an empty answer; nothing was restored"));
    }
    Ok(v)
}

fn endpoint(s: &str) -> Result<url::Url, RecoverError> {
    url::Url::parse(s).map_err(|_| usage("the kit's endpoint is not a valid URL"))
}

/// The engine config of `dest`, asking for its credentials.
fn destination_config(
    dest: &KitDestination,
    p: &mut dyn Prompter,
) -> Result<DestinationConfig, RecoverError> {
    let label = &dest.label;
    Ok(match &dest.location {
        Location::Local { path } => DestinationConfig::Local { path: path.clone() },
        Location::S3 {
            endpoint: e,
            region,
            bucket,
            prefix,
        } => DestinationConfig::S3 {
            endpoint: endpoint(e)?,
            region: region.clone(),
            bucket: bucket.clone(),
            prefix: prefix.clone(),
            access_key: ask_hidden(p, &format!("Access key for {label}: "))?,
            secret_key: ask_hidden(p, &format!("Secret key for {label}: "))?,
        },
        Location::Sftp {
            host,
            port,
            user,
            root,
        } => {
            let key_path = ask_line(
                p,
                &format!("Private key file for {user}@{host} ({label}): "),
            )?;
            let private_key = SecretString::from(
                fs::read_to_string(&key_path)
                    .map_err(|e| usage(format!("cannot read the key file {key_path}: {e}")))?,
            );
            let host_key = ask_line(
                p,
                &format!(
                    "Host key of {host} (one line `<keytype> <base64>`, as ssh-keyscan prints): "
                ),
            )?;
            DestinationConfig::Sftp {
                host: host.clone(),
                port: *port,
                user: user.clone(),
                root: root.clone(),
                private_key,
                host_key,
            }
        }
        Location::WebDav {
            endpoint: e,
            root,
            user,
        } => {
            let user = if user.is_empty() {
                ask_line(p, &format!("User name for {label}: "))?
            } else {
                user.clone()
            };
            DestinationConfig::WebDav {
                endpoint: endpoint(e)?,
                root: root.clone(),
                password: ask_hidden(p, &format!("Password for {user} at {label}: "))?,
                user,
            }
        }
    })
}

// --------------------------------------------------------------- restore

/// Counts what the restore skipped; reports nothing else.
#[derive(Default)]
struct Quiet {
    skipped: AtomicU64,
}

impl Progress for Quiet {
    fn report(&self, _files: u64, _bytes: u64) {}
    fn cancelled(&self) -> bool {
        false
    }
    fn skipped(&self, _path: &str, _reason: &str) {
        self.skipped.fetch_add(1, Ordering::Relaxed);
    }
}

fn engine_failure(label: &str, e: &EngineError) -> RecoverError {
    match e {
        EngineError::NotFound => failed(format!(
            "There is no backup repository at {label}. Check the kit and the destination."
        )),
        EngineError::Auth(m) => failed(format!(
            "{label} refused the credentials, or the kit's password does not open the \
             repository: {m}"
        )),
        EngineError::Locked => failed(format!(
            "The repository at {label} is locked by a running backup. Stop AIO Ops on the \
             old server, or wait, and try again."
        )),
        other => failed(format!("{label}: {other}")),
    }
}

fn pick(snaps: &[SnapshotInfo], wanted: &str, label: &str) -> Result<SnapshotInfo, RecoverError> {
    if snaps.is_empty() {
        return Err(failed(format!(
            "{label} holds no AIO Ops self-backup snapshot."
        )));
    }
    if wanted == "latest" {
        return snaps
            .iter()
            .max_by_key(|s| s.time)
            .cloned()
            .ok_or_else(|| failed("no snapshot"));
    }
    let wanted = wanted.to_ascii_lowercase();
    let hits: Vec<&SnapshotInfo> = snaps
        .iter()
        .filter(|s| s.restic_id.starts_with(&wanted))
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(usage(format!(
            "{label} has no self-backup snapshot {wanted}; `--snapshot latest` takes the newest"
        ))),
        _ => Err(usage(format!(
            "{wanted} matches several snapshots; give more of the id"
        ))),
    }
}

fn find(root: &Path, name: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_file() && e.file_name() == name {
                return Some(p);
            }
            if ft.is_dir() {
                stack.push(p);
            }
        }
    }
    None
}

/// The §8.3 sentence about the Vault, shown verbatim.
pub const VAULT_NOTE: &str = "Vault secrets need the Vault recovery kit (`aio-ops vault recover`).";

fn next_steps(snap: &SnapshotInfo, label: &str, to: &Path, skipped: u64) -> String {
    let when = crate::rfc3339(snap.time).unwrap_or_else(|_| snap.time.to_string());
    let short: String = snap.restic_id.chars().take(8).collect();
    let mut out = format!(
        "Restored self-backup snapshot {short} ({when}) from {label} into {}.\n",
        to.display()
    );
    if skipped > 0 {
        out.push_str(&format!(
            "{skipped} special file(s) (devices, fifos, sockets) were not recreated.\n"
        ));
    }
    let db = find(to, "aio-ops.db");
    let config = find(to, "config.toml");
    let key = find(to, "local.key");
    out.push_str("\nNext steps:\n");
    out.push_str(
        "  1. Install AIO Ops on this server with ./deploy/install.sh, then stop it:\n\
         \x20      systemctl stop aio-ops-server aio-ops-agent\n",
    );
    match &db {
        Some(db) => out.push_str(&format!(
            "  2. Put the database back (first delete any aio-ops.db-wal and aio-ops.db-shm \
             next to the old one):\n\
             \x20      install -o aio-ops -g aio-ops -m 0600 {} /var/lib/aio-ops/aio-ops.db\n",
            db.display()
        )),
        None => out
            .push_str("  2. The snapshot holds no aio-ops.db; it is not a complete self-backup.\n"),
    }
    if let Some(c) = &config {
        out.push_str(&format!(
            "  3. Compare the restored config with the installed one and keep what you need:\n\
             \x20      diff {} /etc/aio-ops/config.toml\n",
            c.display()
        ));
    } else {
        out.push_str("  3. The snapshot holds no config.toml; keep the installed one.\n");
    }
    match &key {
        Some(k) => out.push_str(&format!(
            "  4. Put the local key back:\n\
             \x20      install -o aio-ops -g aio-ops -m 0600 {} /var/lib/aio-ops/local.key\n",
            k.display()
        )),
        None => out.push_str(
            "  4. This backup has no local.key (the default). If you still have the old \
             /var/lib/aio-ops/local.key, put it back. Without it, users re-enrol TOTP and \
             regenerate their recovery codes (passkeys keep working), and the audit chain \
             restarts with an audit.restored anchor row.\n",
        ),
    }
    out.push_str(&format!("  5. {VAULT_NOTE}\n"));
    out.push_str(
        "  6. Start AIO Ops again:\n\
         \x20      systemctl start aio-ops-agent aio-ops-server\n",
    );
    out.push_str(&format!(
        "\nThe restored files hold your data: delete {} once AIO Ops runs again.",
        to.display()
    ));
    out
}

/// Runs the recovery with `prompt` for credentials and `work_dir` as the
/// engine's cache (created 0700 when missing). Returns what to print.
///
/// # Errors
/// See [`RecoverError`]; nothing is written to `--to` before the snapshot
/// has been found.
pub async fn recover(
    args: &RecoverArgs,
    prompt: &mut dyn Prompter,
    work_dir: &Path,
) -> Result<String, RecoverError> {
    let (kit, dest) = plan(args)?;
    let cfg = destination_config(&dest, prompt)?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(work_dir)
        .map_err(|e| failed(format!("cannot create {}: {e}", work_dir.display())))?;
    let label = dest.label.as_str();
    let repo = RusticEngine
        .open_existing(&cfg, &kit.password, work_dir)
        .await
        .map_err(|e| engine_failure(label, &e))?;
    drop(cfg);
    drop(kit);
    let tag = format!("plan:{SELF_PLAN_ID}");
    let snaps = RusticEngine
        .snapshots(&repo, Some(&tag))
        .await
        .map_err(|e| engine_failure(label, &e))?;
    let snap = pick(&snaps, &args.snapshot, label)?;
    // Checked again, created or claimed, and made 0700 without following
    // a symlink; the engine opens it O_NOFOLLOW as well.
    super::target::prepare(&args.to)?;
    let progress = Quiet::default();
    RusticEngine
        .restore(&repo, &snap.restic_id, &args.to, &progress)
        .await
        .map_err(|e| engine_failure(label, &e))?;
    Ok(next_steps(
        &snap,
        label,
        &args.to,
        progress.skipped.load(Ordering::Relaxed),
    ))
}

// ----------------------------------------------------------- the process

/// Root's work base: on the root-only tmpfs, never an inherited `TMPDIR`.
const ROOT_WORK_BASE: &str = "/run/aio-ops-rc";

/// Where work dirs live: [`ROOT_WORK_BASE`] for root, else the temp dir.
fn work_base() -> PathBuf {
    if nix::unistd::geteuid().is_root() {
        PathBuf::from(ROOT_WORK_BASE)
    } else {
        std::env::temp_dir()
    }
}

/// Creates root's base (0700) when missing, then refuses a base that is a
/// symlink, not ours or root's, or writable by others without the sticky
/// bit.
fn ensure_work_base(base: &Path) -> Result<(), RecoverError> {
    let me = nix::unistd::geteuid().as_raw();
    if me == 0 {
        match DirBuilder::new().mode(0o700).create(base) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(failed(format!("cannot create {}: {e}", base.display()))),
        }
    }
    let m = fs::symlink_metadata(base)
        .map_err(|e| failed(format!("cannot inspect {}: {e}", base.display())))?;
    let mode = m.permissions().mode();
    let ok = m.is_dir()
        && (m.uid() == me || m.uid() == 0)
        && (mode & 0o022 == 0 || mode & 0o1000 != 0)
        && (me != 0 || (m.uid() == 0 && mode & 0o077 == 0));
    if ok {
        Ok(())
    } else {
        Err(failed(format!(
            "{} is not a safe place for the work dir (it must be a real directory \
             that only you or root can change)",
            base.display()
        )))
    }
}

/// A fresh work dir under [`work_base`], created exclusively 0700. Short:
/// ssh control sockets live below it.
fn new_work_dir() -> Result<PathBuf, RecoverError> {
    let base = work_base();
    ensure_work_base(&base)?;
    let id = aio_ops_backup::ids::new_id().to_ascii_lowercase();
    let dir = base.join(format!("{WORK_DIR_PREFIX}{}", &id[id.len() - 10..]));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| failed(format!("cannot create {}: {e}", dir.display())))?;
    Ok(dir)
}

/// Prefix of the work dirs [`new_work_dir`] makes.
const WORK_DIR_PREFIX: &str = "aio-rc-";

/// The work dir a re-exec was given must be one [`new_work_dir`] just made
/// under the work base: named `aio-rc-…`, a real directory (no symlink), ours
/// (same euid), 0700 and still empty. Anything else is refused, so the
/// hidden flag can never point the final `remove_dir_all` at another dir.
fn check_work_dir(dir: &Path, temp_base: &Path) -> Result<(), RecoverError> {
    let refuse = || usage("the ssh work dir is not usable");
    let named = dir.parent() == Some(temp_base)
        && dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.len() == WORK_DIR_PREFIX.len() + 10 && n.starts_with(WORK_DIR_PREFIX)
        });
    if !named {
        return Err(refuse());
    }
    let m = fs::symlink_metadata(dir).map_err(|_| refuse())?;
    let ours = m.is_dir()
        && m.uid() == nix::unistd::geteuid().as_raw()
        && m.permissions().mode() & 0o777 == 0o700;
    let empty = ours
        && fs::read_dir(dir)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
    if empty { Ok(()) } else { Err(refuse()) }
}

/// Re-execs this command with the engine's ssh environment and
/// `--ssh-work-dir <work>`. Returns only on failure.
fn re_exec_with_ssh_env(work: &Path) -> RecoverError {
    let env = match aio_ops_backup_engine::ssh_env(work) {
        Ok(env) => env,
        Err(e) => return failed(format!("cannot prepare ssh: {e}")),
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => return failed(format!("cannot find this executable: {e}")),
    };
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let arg0 = if args.is_empty() {
        exe.clone().into_os_string()
    } else {
        args.remove(0)
    };
    let err = Command::new(&exe)
        .arg0(arg0)
        .args(args)
        .arg(SSH_WORK_DIR_FLAG)
        .arg(work)
        .envs(env.vars)
        .exec();
    failed(format!("cannot re-exec for ssh: {err}"))
}

/// Resolves on SIGINT or SIGTERM; never when the handlers cannot be set.
async fn interrupted() {
    use tokio::signal::unix::{SignalKind, signal};
    match (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) {
        (Ok(mut int), Ok(mut term)) => {
            tokio::select! {
                _ = int.recv() => {}
                _ = term.recv() => {}
            }
        }
        _ => std::future::pending().await,
    }
}

/// The `aio-ops backup recover` process: checks, the SFTP re-exec, the
/// recovery on a fresh runtime, then removal of the work dir.
pub fn run(args: RecoverArgs, ssh_work_dir: Option<PathBuf>) -> ExitCode {
    crate::db_cmd::init_tracing();
    let fail = |e: RecoverError| {
        eprintln!("backup recover: {}", e.message());
        e.exit_code()
    };
    let (kit, dest) = match plan(&args) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    drop(kit);
    let provider = dest.location.provider();
    let ssh_env_set = ssh_work_dir.is_some();
    let work = match ssh_work_dir {
        Some(dir) => {
            if provider != "sftp" {
                return fail(usage("the ssh work dir is only for SFTP destinations"));
            }
            if let Err(e) = check_work_dir(&dir, &work_base()) {
                return fail(e);
            }
            dir
        }
        None => match new_work_dir() {
            Ok(dir) => dir,
            Err(e) => return fail(e),
        },
    };
    if needs_ssh_env(provider, ssh_env_set) {
        let e = re_exec_with_ssh_env(&work);
        let _ = fs::remove_dir_all(&work);
        return fail(e);
    }
    if !nix::unistd::geteuid().is_root() {
        eprintln!("backup recover: not running as root; restored files keep your user as owner.");
    }
    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| failed(format!("cannot start the runtime: {e}")))
        .and_then(|rt| {
            let mut prompter = TtyPrompter;
            let r = rt.block_on(async {
                // `biased`: the recovery is polled first, so its prompts run
                // before the signal handlers exist and Ctrl-C at a prompt
                // still ends the process the default way (nothing written
                // yet). Once it waits on the engine, SIGINT/SIGTERM end it
                // here and the work dir (with any ssh key copy) is removed
                // below.
                tokio::select! {
                    biased;
                    r = recover(&args, &mut prompter, &work) => r,
                    () = interrupted() => Err(failed(format!(
                        "interrupted; {} may hold a partial restore: delete it",
                        args.to.display()
                    ))),
                }
            });
            rt.shutdown_timeout(Duration::from_secs(2));
            r
        });
    if provider == "sftp" {
        let _ = aio_ops_backup_engine::ssh_cleanup(&work);
    }
    let _ = fs::remove_dir_all(&work);
    match result {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: char, time: i64) -> SnapshotInfo {
        SnapshotInfo {
            restic_id: id.to_string().repeat(64),
            time,
            paths: vec![],
            tags: vec![],
            bytes_total: 0,
            bytes_new: 0,
            files: 0,
            error_count: 0,
        }
    }

    #[test]
    fn pick_latest_or_a_unique_prefix() {
        let snaps = [info('a', 10), info('b', 30), info('c', 20)];
        assert_eq!(pick(&snaps, "latest", "d").unwrap().time, 30);
        assert_eq!(pick(&snaps, "cccccccc", "d").unwrap().time, 20);
        assert!(matches!(
            pick(&snaps, "dddddddd", "d"),
            Err(RecoverError::Usage(_))
        ));
        assert!(matches!(
            pick(&[], "latest", "d"),
            Err(RecoverError::Failed(_))
        ));
    }

    #[test]
    fn snapshot_argument() {
        assert!(check_snapshot_arg("latest").is_ok());
        assert!(check_snapshot_arg("0123abcd").is_ok());
        assert!(check_snapshot_arg("0123abc").is_err());
        assert!(check_snapshot_arg("newest").is_err());
    }

    #[test]
    fn only_a_fresh_empty_work_dir_is_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let mk = |name: &str| {
            let d = base.join(name);
            DirBuilder::new().mode(0o700).create(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
            d
        };
        let good = mk("aio-rc-0123456789");
        assert!(check_work_dir(&good, base).is_ok());
        // Not under the temp base, or not our name: refused.
        assert!(check_work_dir(&good, Path::new("/elsewhere")).is_err());
        assert!(check_work_dir(&mk("keys"), base).is_err());
        // A populated 0700 dir of ours is never accepted (it would be removed).
        fs::write(good.join("id_ed25519"), b"x").unwrap();
        assert!(check_work_dir(&good, base).is_err());
        // Wrong mode.
        let open = mk("aio-rc-abcdefghij");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_work_dir(&open, base).is_err());
    }

    #[test]
    fn target_may_be_new_or_an_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(check_target(&tmp.path().join("new")).is_ok());
        assert!(check_target(tmp.path()).is_ok());
        fs::write(tmp.path().join("f"), b"x").unwrap();
        assert!(check_target(tmp.path()).is_err());
        assert!(check_target(&tmp.path().join("f")).is_err());
        std::os::unix::fs::symlink(tmp.path().join("new"), tmp.path().join("link")).unwrap();
        assert!(check_target(&tmp.path().join("link")).is_err());
    }
}
