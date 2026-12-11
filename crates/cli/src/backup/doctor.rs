// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's doctor checks (spec M4 §6.3 and §10, ruling R-SFTP).
//! Each check is a thin wrapper over a pure helper the tests call with
//! injected paths.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aio_ops_backup::run::AGENT_DATA_DIR;
use aio_ops_backup_worker::CACHE_DIR;
use nix::unistd::User;

use crate::doctor::{Check, CheckResult, DoctorCtx};

/// The system user backup workers run as.
pub const WORKER_USER: &str = "aio-ops-backup";
/// Below this, the first local repo root gets a warning.
pub const MIN_FREE_BYTES: u64 = 1 << 30;
/// Where install.sh's default local repo root lives (used when the config
/// lists none).
const DEFAULT_LOCAL_ROOT: &str = "/var/backups/aio-ops";
/// The ssh client SFTP destinations run (ruling R-SFTP; the engine's shim
/// execs exactly this path).
const SSH_BIN: &str = "/usr/bin/ssh";

/// The checks, in the order `aio-ops doctor` shows them.
#[must_use]
pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "backup.data_dir",
            run: data_dir,
        },
        Check {
            id: "backup.roots_exist",
            run: roots_exist,
        },
        Check {
            id: "backup.dirs_modes",
            run: dirs_modes,
        },
        Check {
            id: "backup.worker_user",
            run: worker_user,
        },
        Check {
            id: "backup.transient_units",
            run: transient_units,
        },
        Check {
            id: "backup.free_space",
            run: free_space,
        },
        Check {
            id: "backup.ssh_client",
            run: ssh_client,
        },
    ]
}

/// `backup.data_dir`: the self backup only works with the default data dir
/// (the agent binds the database copy from there).
pub fn data_dir(ctx: &DoctorCtx) -> CheckResult {
    let dir = &ctx.config.data_dir;
    if dir == Path::new(AGENT_DATA_DIR) {
        CheckResult::Pass(format!("data_dir is {AGENT_DATA_DIR}"))
    } else {
        CheckResult::Fail(format!(
            "Self backups are disabled: data_dir is {}, but AIO Ops can back itself up only \
             from {AGENT_DATA_DIR} (the agent copies the database from there). Every self \
             backup run fails with data_dir_unsupported. Set data_dir = \"{AGENT_DATA_DIR}\" \
             in the config to turn them back on.",
            dir.display()
        ))
    }
}

/// `backup.roots_exist`: every `backup_roots` and `local_repo_roots` entry
/// is a directory.
pub fn roots_exist(ctx: &DoctorCtx) -> CheckResult {
    let a = &ctx.config.agent;
    let missing: Vec<String> = a
        .backup_roots
        .iter()
        .chain(&a.local_repo_roots)
        .filter(|p| !p.is_dir())
        .map(|p| p.display().to_string())
        .collect();
    if missing.is_empty() {
        CheckResult::Pass("every backup root exists".to_owned())
    } else {
        CheckResult::Warn(format!(
            "these backup roots do not exist (nothing under them can be backed up): {}",
            missing.join(", ")
        ))
    }
}

/// The base directories [`dirs_modes_at`] inspects.
#[derive(Debug, Clone)]
pub struct DirBases {
    /// `spool`, `restore` and `self-copy` live here.
    pub data_dir: PathBuf,
    /// The engine's cache dir.
    pub cache: PathBuf,
    /// The first local repo root.
    pub local_root: PathBuf,
    /// Also compare owners (off in tests that run unprivileged).
    pub check_owner: bool,
}

/// The expected owner of a base dir.
#[derive(Debug, Clone, Copy)]
enum Owner {
    Root,
    Worker,
}

/// `backup.dirs_modes` over injected bases (spec §6.3): a missing base is
/// `Fail`; a wrong mode or owner is `Warn`.
#[must_use]
pub fn dirs_modes_at(b: &DirBases) -> CheckResult {
    let want = [
        (b.data_dir.join("spool"), 0o711, Owner::Root),
        (b.data_dir.join("restore"), 0o711, Owner::Root),
        (b.data_dir.join("self-copy"), 0o711, Owner::Root),
        (b.cache.clone(), 0o700, Owner::Worker),
        (b.local_root.clone(), 0o711, Owner::Root),
    ];
    let worker_uid = if b.check_owner {
        User::from_name(WORKER_USER)
            .ok()
            .flatten()
            .map(|u| u.uid.as_raw())
    } else {
        None
    };
    let (mut missing, mut wrong) = (Vec::new(), Vec::new());
    for (path, mode, owner) in want {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            missing.push(path.display().to_string());
            continue;
        };
        if !meta.is_dir() {
            wrong.push(format!("{} is not a directory", path.display()));
            continue;
        }
        let have = meta.permissions().mode() & 0o7777;
        if have != mode {
            wrong.push(format!(
                "{} has mode {have:04o}, expected {mode:04o}",
                path.display()
            ));
        }
        if b.check_owner {
            let uid = match owner {
                Owner::Root => Some(0),
                Owner::Worker => worker_uid,
            };
            if let Some(uid) = uid
                && meta.uid() != uid
            {
                let name = match owner {
                    Owner::Root => "root",
                    Owner::Worker => WORKER_USER,
                };
                wrong.push(format!("{} is not owned by {name}", path.display()));
            }
        }
    }
    if !missing.is_empty() {
        CheckResult::Fail(format!(
            "backup directories are missing (run ./deploy/install.sh again): {}",
            missing.join(", ")
        ))
    } else if !wrong.is_empty() {
        CheckResult::Warn(wrong.join("; "))
    } else {
        CheckResult::Pass("backup directories have the expected owners and modes".to_owned())
    }
}

fn first_local_root(ctx: &DoctorCtx) -> PathBuf {
    ctx.config
        .agent
        .local_repo_roots
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_LOCAL_ROOT))
}

/// `backup.dirs_modes` on the real paths.
pub fn dirs_modes(ctx: &DoctorCtx) -> CheckResult {
    // The agent's bases are fixed under /var/lib/aio-ops, whatever
    // `data_dir` says (`backup.data_dir` reports that mismatch).
    dirs_modes_at(&DirBases {
        data_dir: PathBuf::from(AGENT_DATA_DIR),
        cache: PathBuf::from(CACHE_DIR),
        local_root: first_local_root(ctx),
        check_owner: true,
    })
}

/// The verdict on the worker user's login shell (`None`: no such user).
#[must_use]
pub fn worker_user_verdict(shell: Option<&Path>) -> CheckResult {
    match shell {
        None => CheckResult::Fail(format!(
            "the system user {WORKER_USER} does not exist; backups cannot run \
             (run ./deploy/install.sh again)"
        )),
        Some(s) if s.ends_with("nologin") || s == Path::new("/bin/false") => {
            CheckResult::Pass(format!("{WORKER_USER} exists and cannot log in"))
        }
        Some(s) => CheckResult::Warn(format!(
            "{WORKER_USER} has the login shell {}; it should be nologin",
            s.display()
        )),
    }
}

/// `backup.worker_user`: `aio-ops-backup` exists and cannot log in.
pub fn worker_user(_ctx: &DoctorCtx) -> CheckResult {
    match User::from_name(WORKER_USER) {
        Ok(u) => worker_user_verdict(u.as_ref().map(|u| u.shell.as_path())),
        Err(e) => CheckResult::Fail(format!("cannot look up {WORKER_USER}: {e}")),
    }
}

/// `backup.transient_units`: `systemd-run` (which the agent's sandboxed
/// worker units need) answers.
pub fn transient_units(_ctx: &DoctorCtx) -> CheckResult {
    let ok = Command::new("systemd-run")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        CheckResult::Pass("systemd-run is available".to_owned())
    } else {
        CheckResult::Fail(
            "systemd-run is not available; backup workers run as transient systemd units"
                .to_owned(),
        )
    }
}

/// The verdict on `free` bytes at `root`.
#[must_use]
pub fn free_space_verdict(root: &Path, free: u64) -> CheckResult {
    let gib = free as f64 / f64::from(1u32 << 30);
    if free < MIN_FREE_BYTES {
        CheckResult::Warn(format!(
            "only {gib:.2} GiB free on {}; local backups may fail",
            root.display()
        ))
    } else {
        CheckResult::Pass(format!("{gib:.1} GiB free on {}", root.display()))
    }
}

/// `backup.free_space`: at least 1 GiB free on the first local repo root.
pub fn free_space(ctx: &DoctorCtx) -> CheckResult {
    let root = first_local_root(ctx);
    match rustix::fs::statvfs(&root) {
        Ok(s) => free_space_verdict(&root, s.f_bavail.saturating_mul(s.f_frsize)),
        Err(e) => CheckResult::Warn(format!(
            "cannot read the free space of {}: {e}",
            root.display()
        )),
    }
}

/// True when `bin` is an executable file.
#[must_use]
pub fn ssh_available(bin: &Path) -> bool {
    std::fs::metadata(bin).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// `backup.ssh_client`: SFTP destinations run the system ssh client, always
/// as /usr/bin/ssh (the engine's shim execs that path, not `PATH`'s).
pub fn ssh_client(_ctx: &DoctorCtx) -> CheckResult {
    if ssh_available(Path::new(SSH_BIN)) {
        CheckResult::Pass(format!("the ssh client is installed ({SSH_BIN})"))
    } else {
        CheckResult::Warn(format!(
            "{SSH_BIN} is missing; SFTP destinations need it (install openssh-client)"
        ))
    }
}
