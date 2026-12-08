// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! Per-job directories the agent creates and removes (spec M4 §6.3). Paths
//! are built only from a validated `job_id` under fixed bases; the bases are
//! injected so tests can use temporary ones.

use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aio_ops_proto::AgentError;
use aio_ops_proto::backup::validate_job_id;
use nix::fcntl::OFlag;
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{Group, User, fchown};

/// Base of the server-made self-backup copies.
pub const SELF_COPY_BASE: &str = "/var/lib/aio-ops/self-copy";
/// Base of restore staging dirs.
pub const RESTORE_BASE: &str = "/var/lib/aio-ops/restore";
/// User and group that own a self-copy job dir.
pub const SELF_COPY_OWNER: &str = "aio-ops";

/// Who owns a new self-copy job dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The user and group of this name; an unknown name is an error.
    Named(String),
    /// Leave ownership as created (tests running without root).
    Unchanged,
}

/// The base directories, created by `install.sh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bases {
    pub self_copy: PathBuf,
    pub restore: PathBuf,
    pub self_copy_owner: Owner,
}

impl Default for Bases {
    fn default() -> Self {
        Self {
            self_copy: PathBuf::from(SELF_COPY_BASE),
            restore: PathBuf::from(RESTORE_BASE),
            self_copy_owner: Owner::Named(SELF_COPY_OWNER.to_owned()),
        }
    }
}

/// `BadRequest` unless `job_id` is a ULID.
///
/// # Errors
/// `BadRequest("invalid job_id")`.
pub fn check_job_id(job_id: &str) -> Result<(), AgentError> {
    if validate_job_id(job_id) {
        Ok(())
    } else {
        Err(AgentError::BadRequest("invalid job_id".to_owned()))
    }
}

fn internal(what: &str, e: impl std::fmt::Display) -> AgentError {
    AgentError::Internal(format!("{what}: {e}"))
}

fn owner_ids(owner: &Owner) -> Result<Option<(nix::unistd::Uid, nix::unistd::Gid)>, AgentError> {
    let Owner::Named(name) = owner else {
        return Ok(None);
    };
    let uid = User::from_name(name)
        .map_err(|e| internal("user lookup", e))?
        .ok_or_else(|| AgentError::Internal(format!("user {name} not found")))?
        .uid;
    let gid = Group::from_name(name)
        .map_err(|e| internal("group lookup", e))?
        .ok_or_else(|| AgentError::Internal(format!("group {name} not found")))?
        .gid;
    Ok(Some((uid, gid)))
}

/// Open `dir` itself, refusing a symlink or anything but a directory.
fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits())
        .open(dir)
}

/// Create `<self_copy>/<job_id>/` owned by [`Bases::self_copy_owner`] with
/// mode 0700 and return it. Idempotent: an existing dir keeps its contents
/// and gets its owner and mode set again.
///
/// # Errors
/// `BadRequest` for an invalid `job_id`; `Internal` when the owner is
/// unknown, the base is missing, or the job path is not a plain directory.
pub fn prepare_self_copy(bases: &Bases, job_id: &str) -> Result<PathBuf, AgentError> {
    check_job_id(job_id)?;
    let ids = owner_ids(&bases.self_copy_owner)?;
    let dir = bases.self_copy.join(job_id);
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(internal("create self-copy dir", e)),
    }
    let f = open_dir_nofollow(&dir).map_err(|e| internal("open self-copy dir", e))?;
    if let Some((uid, gid)) = ids {
        fchown(&f, Some(uid), Some(gid)).map_err(|e| internal("chown self-copy dir", e))?;
    }
    fchmod(&f, Mode::from_bits_truncate(0o700)).map_err(|e| internal("chmod self-copy dir", e))?;
    Ok(dir)
}

/// Remove `<restore>/<job_id>/` and `<self_copy>/<job_id>/` (a symlink in
/// their place is removed, never followed). Missing dirs are fine.
///
/// # Errors
/// `BadRequest` for an invalid `job_id`; `Internal` when a removal fails.
pub fn remove_job_dirs(bases: &Bases, job_id: &str) -> Result<(), AgentError> {
    check_job_id(job_id)?;
    for base in [&bases.restore, &bases.self_copy] {
        let p = base.join(job_id);
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(internal("stat job dir", e)),
        };
        let r = if meta.is_dir() {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        match r {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(internal("remove job dir", e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_bases() {
        let b = Bases::default();
        assert_eq!(b.self_copy, Path::new("/var/lib/aio-ops/self-copy"));
        assert_eq!(b.restore, Path::new("/var/lib/aio-ops/restore"));
        assert_eq!(b.self_copy_owner, Owner::Named("aio-ops".to_owned()));
    }

    #[test]
    fn a_missing_base_is_an_error() {
        let t = tempfile::tempdir().unwrap();
        let b = Bases {
            self_copy: t.path().join("absent"),
            restore: t.path().join("absent2"),
            self_copy_owner: Owner::Unchanged,
        };
        let e = prepare_self_copy(&b, "01JF3Q9V7K2M4N6P8R0S1T2W3X").unwrap_err();
        assert!(matches!(e, AgentError::Internal(_)), "{e:?}");
        assert!(remove_job_dirs(&b, "01JF3Q9V7K2M4N6P8R0S1T2W3X").is_ok());
    }
}
