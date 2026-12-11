// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The `--to` directory of `aio-ops backup recover`, which runs as root and
//! whose output the operator installs as the server database. Nobody else
//! may own, swap or rename it:
//! - `--to` is new (created with a non-recursive `mkdir`), or an existing
//!   real directory (never a symlink) owned by us and empty;
//! - its parent is owned by us or root and not writable by group or other,
//!   unless it is sticky (as `/tmp`), so nobody else can rename or replace
//!   `--to` once checked;
//! - it is opened `O_DIRECTORY|O_NOFOLLOW` and made 0700 through that fd,
//!   and the engine opens it `O_NOFOLLOW` again.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::recover::RecoverError;

const CHOOSE: &str = "Choose an empty or new directory that only you can change.";

/// What `lstat` says about an existing `--to`.
#[derive(Debug, Clone, Copy)]
pub struct Existing {
    pub is_dir: bool,
    pub is_symlink: bool,
    pub uid: u32,
    pub empty: bool,
}

/// The verdict on an existing `--to` for a process with `euid`.
///
/// # Errors
/// The reason it is refused.
pub fn existing_verdict(e: &Existing, euid: u32) -> Result<(), &'static str> {
    if e.is_symlink {
        Err("is a symbolic link")
    } else if !e.is_dir {
        Err("exists and is not a directory")
    } else if e.uid != euid {
        Err("is owned by another user")
    } else if !e.empty {
        Err("is not empty")
    } else {
        Ok(())
    }
}

/// The verdict on the parent of `--to` (its owner and mode bits).
///
/// # Errors
/// The reason it is refused.
pub fn parent_verdict(uid: u32, mode: u32, euid: u32) -> Result<(), &'static str> {
    if uid != euid && uid != 0 {
        Err("is in a directory owned by another user")
    } else if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        Err("is in a directory other users can write to")
    } else {
        Ok(())
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn refuse(to: &Path, why: &str) -> RecoverError {
    RecoverError::Usage(format!("{} {why}. {CHOOSE}", to.display()))
}

fn io_failed(what: &str, p: &Path, e: &dyn std::fmt::Display) -> RecoverError {
    RecoverError::Failed(format!("cannot {what} {}: {e}", p.display()))
}

/// The parent dir of `to` (`.` for a bare name).
fn parent_of(to: &Path) -> PathBuf {
    match to.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn check_parent(to: &Path, parent: &Path) -> Result<(), RecoverError> {
    let m = fs::metadata(parent).map_err(|e| io_failed("inspect", parent, &e))?;
    if !m.is_dir() {
        return Err(refuse(to, "is not inside a directory"));
    }
    parent_verdict(m.uid(), m.permissions().mode(), euid()).map_err(|why| refuse(to, why))
}

fn check_existing(to: &Path, m: &fs::Metadata) -> Result<(), RecoverError> {
    let is_dir = m.is_dir();
    let empty = is_dir
        && fs::read_dir(to)
            .map_err(|e| io_failed("read", to, &e))?
            .next()
            .is_none();
    let e = Existing {
        is_dir,
        is_symlink: m.file_type().is_symlink(),
        uid: m.uid(),
        empty,
    };
    existing_verdict(&e, euid()).map_err(|why| refuse(to, why))
}

/// Checks `--to` without changing anything. A missing parent is checked at
/// its nearest existing ancestor.
///
/// # Errors
/// `Usage` when `--to` is refused.
pub fn check(to: &Path) -> Result<(), RecoverError> {
    let mut parent = parent_of(to);
    while !parent.exists() {
        match parent.parent() {
            Some(p) if !p.as_os_str().is_empty() => parent = p.to_path_buf(),
            _ => {
                parent = PathBuf::from(".");
                break;
            }
        }
    }
    check_parent(to, &parent)?;
    match fs::symlink_metadata(to) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_failed("inspect", to, &e)),
        Ok(m) => check_existing(to, &m),
    }
}

/// Creates or claims `--to` (see the module doc) and leaves it 0700.
///
/// # Errors
/// `Usage` when `--to` is refused; `Failed` on I/O errors.
pub fn prepare(to: &Path) -> Result<(), RecoverError> {
    check(to)?;
    let parent = parent_of(to);
    if !parent.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .map_err(|e| io_failed("create", &parent, &e))?;
    }
    check_parent(to, &parent)?;
    match rustix::fs::mkdir(to, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            let m = fs::symlink_metadata(to).map_err(|e| io_failed("inspect", to, &e))?;
            check_existing(to, &m)?;
        }
        Err(e) => return Err(io_failed("create", to, &e)),
    }
    let fd = rustix::fs::open(
        to,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_failed("open", to, &e))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| io_failed("inspect", to, &e))?;
    if st.st_uid != euid() {
        return Err(refuse(to, "is owned by another user"));
    }
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700))
        .map_err(|e| io_failed("set the mode of", to, &e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn existing(uid: u32) -> Existing {
        Existing {
            is_dir: true,
            is_symlink: false,
            uid,
            empty: true,
        }
    }

    #[test]
    fn an_existing_target_must_be_our_empty_real_dir() {
        assert!(existing_verdict(&existing(1000), 1000).is_ok());
        assert_eq!(
            existing_verdict(&existing(1001), 1000),
            Err("is owned by another user")
        );
        // Root restoring into a user's pre-made dir is refused too.
        assert!(existing_verdict(&existing(1000), 0).is_err());
        let link = Existing {
            is_symlink: true,
            is_dir: false,
            ..existing(1000)
        };
        assert_eq!(existing_verdict(&link, 1000), Err("is a symbolic link"));
        let full = Existing {
            empty: false,
            ..existing(1000)
        };
        assert_eq!(existing_verdict(&full, 1000), Err("is not empty"));
    }

    #[test]
    fn the_parent_must_be_ours_or_roots_and_not_shared_writable() {
        assert!(parent_verdict(1000, 0o40755, 1000).is_ok());
        assert!(parent_verdict(0, 0o40755, 1000).is_ok());
        assert!(parent_verdict(0, 0o41777, 0).is_ok(), "sticky /tmp");
        assert!(
            parent_verdict(1001, 0o40755, 0).is_err(),
            "another user's dir"
        );
        assert!(parent_verdict(1000, 0o40777, 1000).is_err());
        assert!(parent_verdict(1000, 0o40775, 1000).is_err());
    }

    #[test]
    fn prepare_creates_or_claims_and_refuses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let new = tmp.path().join("a").join("b");
        prepare(&new).unwrap();
        assert_eq!(
            fs::metadata(&new).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let existing = tmp.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        prepare(&existing).unwrap();
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(matches!(prepare(&link), Err(RecoverError::Usage(_))));
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755,
            "chmod went through the symlink"
        );
    }
}
