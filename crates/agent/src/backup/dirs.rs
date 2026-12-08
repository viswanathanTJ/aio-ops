// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! Per-job directories the agent creates and removes (spec M4 §6.3). Paths
//! are built only from a validated `job_id` under fixed bases; the bases are
//! injected so tests can use temporary ones.
//!
//! `/var/lib/aio-ops` belongs to the server user, who could swap a base for
//! a symlink or a dir of its own. So each base is opened `O_NOFOLLOW`, must be
//! owned by [`Bases::base_owner_uid`] and not group- or other-writable, and
//! every later step (`mkdirat`, `openat`, `unlinkat`, the recursive removal)
//! runs relative to that fd without following a symlink. A directory's
//! entries are listed through `/proc/self/fd/<fd>`, the opened directory
//! itself.

use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aio_ops_proto::AgentError;
use aio_ops_proto::backup::validate_job_id;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, SFlag, fchmod, fstatat, mkdirat};
use nix::unistd::{Gid, Group, Uid, UnlinkatFlags, User, fchown, geteuid, unlinkat};

/// Base of the server-made self-backup copies.
pub const SELF_COPY_BASE: &str = "/var/lib/aio-ops/self-copy";
/// Base of restore staging dirs.
pub const RESTORE_BASE: &str = "/var/lib/aio-ops/restore";
/// User and group that own a self-copy job dir.
pub const SELF_COPY_OWNER: &str = "aio-ops";
/// User and group that own a local repo dir (the worker's).
pub const REPO_OWNER: &str = "aio-ops-backup";

/// Who owns a new self-copy job dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The user and group of this name; an unknown name is an error.
    Named(String),
    /// These ids.
    Ids(u32, u32),
}

/// The base directories, created by `install.sh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bases {
    pub self_copy: PathBuf,
    pub restore: PathBuf,
    pub self_copy_owner: Owner,
    /// Who owns a local repo dir under `[agent] local_repo_roots`.
    pub repo_owner: Owner,
    /// The uid each base (and each local repo root) must be owned by: the agent's own euid (root in
    /// production).
    pub base_owner_uid: u32,
}

impl Default for Bases {
    fn default() -> Self {
        Self {
            self_copy: PathBuf::from(SELF_COPY_BASE),
            restore: PathBuf::from(RESTORE_BASE),
            self_copy_owner: Owner::Named(SELF_COPY_OWNER.to_owned()),
            repo_owner: Owner::Named(REPO_OWNER.to_owned()),
            base_owner_uid: geteuid().as_raw(),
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

fn owner_ids(owner: &Owner) -> Result<(Uid, Gid), AgentError> {
    match owner {
        Owner::Ids(u, g) => Ok((Uid::from_raw(*u), Gid::from_raw(*g))),
        Owner::Named(name) => {
            let uid = User::from_name(name)
                .map_err(|e| internal("user lookup", e))?
                .ok_or_else(|| AgentError::Internal(format!("user {name} not found")))?
                .uid;
            let gid = Group::from_name(name)
                .map_err(|e| internal("group lookup", e))?
                .ok_or_else(|| AgentError::Internal(format!("group {name} not found")))?
                .gid;
            Ok((uid, gid))
        }
    }
}

const DIR_FLAGS: OFlag = OFlag::O_DIRECTORY
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC)
    .union(OFlag::O_RDONLY);

/// Open `base` without following a symlink and check it is a directory
/// owned by `uid` that nobody else can write.
fn open_base(base: &Path, uid: u32) -> Result<File, AgentError> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(DIR_FLAGS.bits())
        .open(base)
        .map_err(|e| internal("open base dir", e))?;
    let m = f.metadata().map_err(|e| internal("stat base dir", e))?;
    if m.uid() != uid {
        return Err(AgentError::Internal("base dir has a foreign owner".into()));
    }
    if m.mode() & 0o022 != 0 {
        return Err(AgentError::Internal(
            "base dir is group- or other-writable".into(),
        ));
    }
    Ok(f)
}

/// Create `<self_copy>/<job_id>/` owned by [`Bases::self_copy_owner`] with
/// mode 0700 and return it. Idempotent: an existing dir keeps its contents
/// and gets its owner and mode set again.
///
/// # Errors
/// `BadRequest` for an invalid `job_id`; `Internal` when the owner is
/// unknown, the base is missing, a symlink, foreign-owned or writable by
/// others, or the job path is not a plain directory.
pub fn prepare_self_copy(bases: &Bases, job_id: &str) -> Result<PathBuf, AgentError> {
    check_job_id(job_id)?;
    let (uid, gid) = owner_ids(&bases.self_copy_owner)?;
    let base = open_base(&bases.self_copy, bases.base_owner_uid)?;
    match mkdirat(&base, job_id, Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(e) => return Err(internal("create self-copy dir", e)),
    }
    let dir = openat(&base, job_id, DIR_FLAGS, Mode::empty())
        .map_err(|e| internal("open self-copy dir", e))?;
    fchown(&dir, Some(uid), Some(gid)).map_err(|e| internal("chown self-copy dir", e))?;
    fchmod(&dir, Mode::from_bits_truncate(0o700))
        .map_err(|e| internal("chmod self-copy dir", e))?;
    Ok(bases.self_copy.join(job_id))
}

/// Create `<root>/<name>/` owned by [`Bases::repo_owner`] with mode 0700
/// and return it (spec §6.3: local repo dirs). The root is checked like a
/// base ([`open_base`]); the dir is created and fixed up through its fd, so
/// a symlink in its place is refused. Idempotent: an existing repo keeps
/// its contents.
///
/// # Errors
/// `BadRequest` for an invalid `name`; `Internal` when the owner is
/// unknown, the root fails the base checks or the name is not a plain
/// directory.
pub fn prepare_repo_dir(bases: &Bases, root: &Path, name: &str) -> Result<PathBuf, AgentError> {
    if !aio_ops_proto::backup::validate_repo_name(name) {
        return Err(AgentError::BadRequest("invalid repo name".to_owned()));
    }
    let (uid, gid) = owner_ids(&bases.repo_owner)?;
    let base = open_base(root, bases.base_owner_uid)?;
    match mkdirat(&base, name, Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(e) => return Err(internal("create repo dir", e)),
    }
    let dir =
        openat(&base, name, DIR_FLAGS, Mode::empty()).map_err(|e| internal("open repo dir", e))?;
    fchown(&dir, Some(uid), Some(gid)).map_err(|e| internal("chown repo dir", e))?;
    fchmod(&dir, Mode::from_bits_truncate(0o700)).map_err(|e| internal("chmod repo dir", e))?;
    Ok(root.join(name))
}

fn is_dir_at<Fd: AsFd>(parent: Fd, name: &CStr) -> nix::Result<bool> {
    let st = fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    Ok(SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFDIR)
}

/// Remove `name` under `parent`, recursively, never following a symlink:
/// a symlink or file is unlinked, a directory is opened `O_NOFOLLOW` and
/// emptied through its own fd.
fn remove_tree_at(parent: &OwnedFd, name: &CStr) -> nix::Result<()> {
    if !is_dir_at(parent, name)? {
        return unlinkat(parent, name, UnlinkatFlags::NoRemoveDir);
    }
    let fd = openat(parent, name, DIR_FLAGS, Mode::empty())?;
    // List through the fd's magic link, which names the opened directory
    // itself (no path lookup, so a rename or swap cannot redirect it).
    let listing = fs::read_dir(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map_err(|e| Errno::from_raw(e.raw_os_error().unwrap_or(Errno::EIO as i32)))?;
    let mut entries: Vec<CString> = Vec::new();
    for e in listing {
        let e = e.map_err(|e| Errno::from_raw(e.raw_os_error().unwrap_or(Errno::EIO as i32)))?;
        entries.push(CString::new(e.file_name().into_vec()).map_err(|_| Errno::EINVAL)?);
    }
    for n in &entries {
        remove_tree_at(&fd, n)?;
    }
    unlinkat(parent, name, UnlinkatFlags::RemoveDir)
}

/// Remove `<restore>/<job_id>/` and `<self_copy>/<job_id>/` (a symlink in
/// their place is removed, never followed). Missing dirs are fine.
///
/// # Errors
/// `BadRequest` for an invalid `job_id`; `Internal` when a base fails the
/// [`open_base`] checks or a removal fails.
pub fn remove_job_dirs(bases: &Bases, job_id: &str) -> Result<(), AgentError> {
    check_job_id(job_id)?;
    let name = CString::new(job_id).map_err(|e| internal("job id", e))?;
    for base in [&bases.restore, &bases.self_copy] {
        let base: OwnedFd = open_base(base, bases.base_owner_uid)?.into();
        match remove_tree_at(&base, &name) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => return Err(internal("remove job dir", io::Error::from(e))),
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
        assert_eq!(b.repo_owner, Owner::Named("aio-ops-backup".to_owned()));
        assert_eq!(b.base_owner_uid, geteuid().as_raw());
    }

    #[test]
    fn a_missing_base_is_an_error() {
        let t = tempfile::tempdir().unwrap();
        let b = Bases {
            self_copy: t.path().join("absent"),
            restore: t.path().join("absent2"),
            self_copy_owner: Owner::Ids(geteuid().as_raw(), nix::unistd::getegid().as_raw()),
            repo_owner: Owner::Ids(geteuid().as_raw(), nix::unistd::getegid().as_raw()),
            base_owner_uid: geteuid().as_raw(),
        };
        let j = "01JF3Q9V7K2M4N6P8R0S1T2W3X";
        assert!(matches!(
            prepare_self_copy(&b, j).unwrap_err(),
            AgentError::Internal(_)
        ));
        assert!(matches!(
            remove_job_dirs(&b, j).unwrap_err(),
            AgentError::Internal(_)
        ));
    }

    #[test]
    fn deep_tree_with_inner_symlinks_is_removed_without_following() {
        let t = tempfile::tempdir().unwrap();
        let base = t.path().join("base");
        let outside = t.path().join("outside");
        fs::create_dir_all(base.join("j/a/b/c")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep"), b"x").unwrap();
        fs::write(base.join("j/a/b/c/f"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, base.join("j/a/link")).unwrap();
        fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let fd: OwnedFd = open_base(&base, geteuid().as_raw()).unwrap().into();
        remove_tree_at(&fd, c"j").unwrap();
        assert!(!base.join("j").exists());
        assert!(outside.join("keep").is_file());
    }

    fn test_bases() -> Bases {
        let me = (geteuid().as_raw(), nix::unistd::getegid().as_raw());
        Bases {
            self_copy: PathBuf::from("/nonexistent"),
            restore: PathBuf::from("/nonexistent"),
            self_copy_owner: Owner::Ids(me.0, me.1),
            repo_owner: Owner::Ids(me.0, me.1),
            base_owner_uid: me.0,
        }
    }

    #[test]
    fn repo_dir_is_created_0700_and_kept() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("repos");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711)).unwrap();
        let b = test_bases();
        let p = prepare_repo_dir(&b, &root, "main").unwrap();
        assert_eq!(p, root.join("main"));
        let m = fs::metadata(&p).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.mode() & 0o7777, 0o700);
        fs::write(p.join("config"), b"x").unwrap();
        prepare_repo_dir(&b, &root, "main").unwrap();
        assert!(p.join("config").is_file());
        assert!(matches!(
            prepare_repo_dir(&b, &root, "Main").unwrap_err(),
            AgentError::BadRequest(_)
        ));
    }

    #[test]
    fn repo_dir_refuses_a_symlink_or_a_writable_root() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("repos");
        let outside = t.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("main")).unwrap();
        let b = test_bases();
        assert!(matches!(
            prepare_repo_dir(&b, &root, "main").unwrap_err(),
            AgentError::Internal(_)
        ));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            prepare_repo_dir(&b, &root, "other").unwrap_err(),
            AgentError::Internal(_)
        ));
        assert!(!root.join("other").exists());
    }
}
