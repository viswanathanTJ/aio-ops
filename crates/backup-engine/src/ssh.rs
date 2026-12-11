//! Per-job ssh state for the SFTP destination (ruling R-SFTP).
//!
//! opendal's SFTP service execs `ssh` from `PATH` (openssh 0.11, BatchMode,
//! `-i <keyfile>`) and puts its ControlMaster sockets under
//! `$XDG_STATE_HOME`. It cannot name a known_hosts file or an ssh config. So
//! each job gets its own directory `<cache>/ssh/<name>/` (0700) holding:
//!
//! - `lock`: held (flock) by the job process for its whole life;
//! - per destination `n`: `key-<n>` (the private key), `dest-<n>.known_hosts`
//!   (its stored host key under the alias `aio-dest-<n>`) and `dest-<n>.conf`
//!   (`Host aio-dest-<n>` with the real HostName/Port, `HostKeyAlias` and its
//!   own `UserKnownHostsFile`), all 0600. opendal connects to the alias, so
//!   a destination's host key is never trusted for another one;
//! - `config` (0600): includes the destination blocks, then defaults that
//!   trust no host key (`UserKnownHostsFile /dev/null`), strict checking,
//!   key-only auth, no agent;
//! - `bin/ssh` (0700): a shim that runs `/usr/bin/ssh -F <config> "$@"`.
//!
//! `PATH` and `XDG_STATE_HOME` must point there when the process starts:
//! with `unsafe_code` forbidden the engine cannot change its own
//! environment. The launcher (the worker's re-exec, or a test parent) calls
//! [`ssh_env`] and applies [`SshEnv::vars`] to the exec or spawn. Without
//! them `operator()` refuses SFTP rather than run the system ssh with the
//! user's own config. The job calls [`ssh_cleanup`] at exit; directories
//! left by dead jobs are swept by the next `operator()` call.

use std::{
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

use aio_ops_proto::secret::SecretString;

use crate::{config, error::EngineError};

/// The ssh binary the shim runs (openssh-client is a host dependency).
pub(crate) const SSH_BIN: &str = "/usr/bin/ssh";

/// A job dir with no lock file is left alone this long (it may be between
/// creation and locking).
const UNLOCKED_GRACE: Duration = Duration::from_secs(600);

/// Longest unix socket path, without the NUL.
const SUN_PATH_MAX: usize = 107;

/// What ssh appends to the job dir for a control socket:
/// `/.ssh-connection` plus 6 random characters, `/master`, and ssh's
/// `.<16 random>` temp suffix.
const SOCKET_SUFFIX: usize = "/.ssh-connection".len() + 6 + "/master".len() + 17;

/// Locks of the job dirs this process uses, held until exit.
static HELD: Mutex<Vec<File>> = Mutex::new(Vec::new());

/// Destination counter: each SFTP destination built in a process gets its
/// own alias, key, known_hosts and config block.
static DESTS: AtomicU32 = AtomicU32::new(0);

/// The environment a job process must start with to use SFTP.
#[derive(Clone, Debug)]
pub struct SshEnv {
    /// The job's ssh dir, `<cache>/ssh/<name>`.
    pub dir: PathBuf,
    /// `PATH` (the shim dir first) and `XDG_STATE_HOME` (the job dir).
    pub vars: Vec<(OsString, OsString)>,
}

fn io_err(what: &str, err: &std::io::Error) -> EngineError {
    EngineError::io(format!("{what}: {err}"))
}

fn ssh_root(cache_dir: &Path) -> PathBuf {
    cache_dir.join("ssh")
}

/// Paths end up in an ssh config (double-quoted, `%` expanded) and in a
/// shell script (single-quoted).
fn check_path(p: &Path) -> Result<&str, EngineError> {
    let s = p
        .to_str()
        .ok_or_else(|| EngineError::Io("the ssh dir path is not UTF-8".into()))?;
    if !p.is_absolute() || s.contains(['"', '%', '\\']) || s.chars().any(char::is_control) {
        return Err(EngineError::Io(
            "the cache dir must be an absolute path without quotes, % or control characters".into(),
        ));
    }
    if s.len() + SOCKET_SUFFIX > SUN_PATH_MAX {
        return Err(EngineError::Io(format!(
            "the cache dir path is too long for ssh control sockets (at most {} bytes)",
            SUN_PATH_MAX - SOCKET_SUFFIX - "/ssh/".len() - 12
        )));
    }
    Ok(s)
}

/// Picks a fresh job dir under `cache_dir` and the environment that selects
/// it. Nothing is written yet.
///
/// # Errors
/// If the cache path is unusable for ssh or no randomness is available.
pub fn ssh_env(cache_dir: &Path) -> Result<SshEnv, EngineError> {
    let mut raw = [0u8; 6];
    getrandom::fill(&mut raw).map_err(|e| EngineError::Io(format!("no randomness: {e}")))?;
    let name: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let dir = ssh_root(cache_dir).join(name);
    check_path(&dir)?;
    let bin = dir.join("bin");
    let mut path = OsString::from(&bin);
    match std::env::var_os("PATH") {
        Some(p) if !p.is_empty() => {
            path.push(":");
            path.push(p);
        }
        _ => path.push(":/usr/bin:/bin"),
    }
    Ok(SshEnv {
        vars: vec![
            ("PATH".into(), path),
            ("XDG_STATE_HOME".into(), dir.clone().into_os_string()),
        ],
        dir,
    })
}

/// The job dir named by this process's environment, if [`ssh_env`]'s
/// variables were applied for `cache_dir`.
fn current_dir(cache_dir: &Path) -> Result<PathBuf, EngineError> {
    let missing = || {
        EngineError::Io(
            "SFTP needs the ssh environment from ssh_env() applied when the process starts".into(),
        )
    };
    let dir = PathBuf::from(std::env::var_os("XDG_STATE_HOME").ok_or_else(missing)?);
    if dir.parent() != Some(ssh_root(cache_dir).as_path()) {
        return Err(missing());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    if std::env::split_paths(&path).next() != Some(dir.join("bin")) {
        return Err(missing());
    }
    check_path(&dir)?;
    Ok(dir)
}

fn mkdir_0700(p: &Path) -> Result<(), EngineError> {
    match DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err("creating the ssh dir failed", &e)),
    }
    let meta = fs::symlink_metadata(p).map_err(|e| io_err("reading the ssh dir failed", &e))?;
    if !meta.is_dir() {
        return Err(EngineError::Io("the ssh dir is not a directory".into()));
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
        .map_err(|e| io_err("setting the ssh dir mode failed", &e))
}

/// Writes `p` atomically: a new temp file in the same dir, created with
/// `mode`, synced, then renamed over `p`. `p` never goes missing or half
/// written, so an ssh started meanwhile sees the old or the new file (an
/// absent shim would make PATH fall through to the system ssh).
pub(crate) fn write_atomic(p: &Path, data: &[u8], mode: u32) -> Result<(), EngineError> {
    let mut raw = [0u8; 6];
    getrandom::fill(&mut raw).map_err(|e| EngineError::Io(format!("no randomness: {e}")))?;
    let suffix: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let name = p
        .file_name()
        .ok_or_else(|| EngineError::Io("an ssh file has no name".into()))?
        .to_string_lossy();
    let tmp = p.with_file_name(format!(".{name}.tmp-{suffix}"));
    let res = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, p)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(io_err("writing an ssh file failed", &e));
    }
    Ok(())
}

/// The job-wide config: per-destination blocks first (first value wins),
/// then defaults that trust no host key at all.
fn ssh_config(dir: &str) -> String {
    format!(
        "Include \"{dir}/dest-*.conf\"\n\
         Host *\n\
         \x20 UserKnownHostsFile /dev/null\n\
         \x20 GlobalKnownHostsFile /dev/null\n\
         \x20 StrictHostKeyChecking yes\n\
         \x20 UpdateHostKeys no\n\
         \x20 CheckHostIP no\n\
         \x20 IdentitiesOnly yes\n\
         \x20 IdentityAgent none\n\
         \x20 ForwardAgent no\n\
         \x20 BatchMode yes\n\
         \x20 PasswordAuthentication no\n\
         \x20 KbdInteractiveAuthentication no\n\
         \x20 ControlPath \"{dir}/cm-%C\"\n\
         \x20 ConnectTimeout 30\n\
         \x20 ServerAliveInterval 15\n\
         \x20 ServerAliveCountMax 4\n"
    )
}

/// One destination's block: ssh connects to `alias`, which maps to the real
/// host and checks the host key only against this destination's own
/// known_hosts file (HostKeyAlias), so two destinations never share pins.
fn dest_config(alias: &str, host: &str, port: u16, known_hosts: &str) -> String {
    format!(
        "Host {alias}\n\
         \x20 HostName {host}\n\
         \x20 Port {port}\n\
         \x20 HostKeyAlias {alias}\n\
         \x20 UserKnownHostsFile \"{known_hosts}\"\n"
    )
}

/// What `prepare` set up for one SFTP destination.
pub(crate) struct Prepared {
    /// The private key file.
    pub(crate) key: PathBuf,
    /// The opendal endpoint (`ssh://<alias>`).
    pub(crate) endpoint: String,
}

/// Writes the job dir for one SFTP destination: its own key, known_hosts
/// and config block under a fresh alias, plus the shared config and shim.
pub(crate) fn prepare(
    cache_dir: &Path,
    host: &str,
    port: u16,
    private_key: &SecretString,
    host_key: &str,
) -> Result<Prepared, EngineError> {
    let dir = current_dir(cache_dir)?;
    let dir_s = check_path(&dir)?.to_string();
    mkdir_0700(&ssh_root(cache_dir))?;
    mkdir_0700(&dir)?;

    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("lock"))
        .map_err(|e| io_err("creating the ssh lock failed", &e))?;
    match lock.try_lock() {
        Ok(()) => {
            if let Ok(mut held) = HELD.lock() {
                held.push(lock);
            }
        }
        // Already held by this process through another descriptor.
        Err(std::fs::TryLockError::WouldBlock) => {}
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(io_err("locking the ssh dir failed", &e));
        }
    }
    sweep_stale(cache_dir);

    let key = private_key.expose();
    if !key.trim_start().starts_with("-----BEGIN ") {
        return Err(EngineError::Io(
            "the SFTP private key must be an unencrypted PEM or OpenSSH key".into(),
        ));
    }
    let host_key = config::parse_host_key(host_key)?;
    let n = DESTS.fetch_add(1, Ordering::Relaxed);
    let alias = format!("aio-dest-{n}");

    let mut key_body = key.as_bytes().to_vec();
    if !key_body.ends_with(b"\n") {
        key_body.push(b'\n');
    }
    let key_path = dir.join(format!("key-{n}"));
    let written = write_atomic(&key_path, &key_body, 0o600);
    zeroize::Zeroize::zeroize(&mut key_body);
    written?;

    let kh = dir.join(format!("dest-{n}.known_hosts"));
    write_atomic(&kh, format!("{alias} {host_key}\n").as_bytes(), 0o600)?;
    let kh_s = check_path(&kh)?.to_string();
    write_atomic(
        &dir.join(format!("dest-{n}.conf")),
        dest_config(&alias, host, port, &kh_s).as_bytes(),
        0o600,
    )?;

    let cfg = dir.join("config");
    write_atomic(&cfg, ssh_config(&dir_s).as_bytes(), 0o600)?;

    let bin = dir.join("bin");
    mkdir_0700(&bin)?;
    let cfg_s = check_path(&cfg)?.replace('\'', r"'\''");
    let shim = format!("#!/bin/sh\nexec {SSH_BIN} -F '{cfg_s}' \"$@\"\n");
    write_atomic(&bin.join("ssh"), shim.as_bytes(), 0o700)?;
    Ok(Prepared {
        key: key_path,
        endpoint: format!("ssh://{alias}"),
    })
}

/// Removes this job's ssh dir (keys included). The job calls it at exit.
///
/// # Errors
/// If the environment does not name a job dir under `cache_dir`, or
/// removing it fails.
pub fn ssh_cleanup(cache_dir: &Path) -> Result<(), EngineError> {
    let dir = current_dir(cache_dir)?;
    if let Ok(mut held) = HELD.lock() {
        held.clear();
    }
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("removing the ssh dir failed", &e)),
    }
}

/// Removes job dirs whose owner is gone: the lock is free, or there is no
/// lock and the dir is older than the grace period. Best effort.
pub(crate) fn sweep_stale(cache_dir: &Path) {
    let own = current_dir(cache_dir).ok();
    let Ok(entries) = fs::read_dir(ssh_root(cache_dir)) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if Some(&path) == own.as_ref() || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let stale = match File::open(path.join("lock")) {
            Ok(f) => f.try_lock().is_ok(),
            Err(_) => entry.metadata().and_then(|m| m.modified()).is_ok_and(|t| {
                SystemTime::now()
                    .duration_since(t)
                    .is_ok_and(|age| age > UNLOCKED_GRACE)
            }),
        };
        if stale {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_puts_the_shim_first() {
        let env = ssh_env(Path::new("/var/cache/aio-ops")).unwrap();
        assert!(env.dir.starts_with("/var/cache/aio-ops/ssh"));
        let path = &env.vars[0];
        assert_eq!(path.0, "PATH");
        assert_eq!(
            std::env::split_paths(&path.1).next(),
            Some(env.dir.join("bin"))
        );
        assert_eq!(
            env.vars[1],
            ("XDG_STATE_HOME".into(), env.dir.clone().into())
        );
    }

    #[test]
    fn long_or_odd_cache_paths_are_refused() {
        assert!(ssh_env(&PathBuf::from(format!("/{}", "x".repeat(60)))).is_err());
        assert!(ssh_env(Path::new("/tmp/a\"b")).is_err());
        assert!(ssh_env(Path::new("/tmp/a%b")).is_err());
        assert!(ssh_env(Path::new("relative")).is_err());
    }

    #[test]
    fn config_is_strict() {
        let c = ssh_config("/c/ssh/x");
        assert!(c.starts_with("Include \"/c/ssh/x/dest-*.conf\"\n"));
        for l in [
            "StrictHostKeyChecking yes",
            "UserKnownHostsFile /dev/null",
            "GlobalKnownHostsFile /dev/null",
            "ForwardAgent no",
            "IdentityAgent none",
        ] {
            assert!(c.lines().any(|x| x.trim() == l), "{l}");
        }
        let d = dest_config("aio-dest-1", "203.0.113.5", 2222, "/c/kh");
        assert!(
            d.contains("HostKeyAlias aio-dest-1") && d.contains("UserKnownHostsFile \"/c/kh\"")
        );
    }

    /// I2: a file being rewritten is never missing at its final path.
    #[test]
    fn atomic_rewrite_never_leaves_the_path_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("ssh");
        write_atomic(&p, b"v0", 0o700).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                for i in 0..2000 {
                    write_atomic(&p, format!("v{i}").as_bytes(), 0o700).unwrap();
                }
                stop.store(true, Ordering::SeqCst);
            });
            let mut seen = 0u64;
            while !stop.load(Ordering::SeqCst) {
                let data = fs::read(&p).expect("final path must always exist");
                assert!(data.starts_with(b"v"), "partial content {data:?}");
                seen += 1;
            }
            assert!(seen > 0);
        });
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let left: Vec<_> = fs::read_dir(tmp.path()).unwrap().collect();
        assert_eq!(left.len(), 1, "no temp files left");
    }
}
