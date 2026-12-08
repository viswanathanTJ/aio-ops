// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! Backup source paths: a [`RootedPath`] beneath `[agent] backup_roots`,
//! checked against [`ALWAYS_DENY`] and [`BACKUP_DENY`] and opened with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`. Every refusal is
//! `Refused{reason:"path_denied"}`; `detail` names the rule, never the path.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use aio_ops_proto::rooted::RootedPath;
use aio_ops_proto::{AgentError, Refusal};
use nix::errno::Errno;

use crate::ctx::AgentRoots;
use crate::rooted::{ALWAYS_DENY, OpenOptions, is_denied, open_beneath};

/// The lane's denies on top of [`ALWAYS_DENY`]. `/var/lib/docker` is denied
/// except `/var/lib/docker/volumes/*/_data` and everything under it (see
/// [`denied`]): a volume's data, never Docker's own state or volume metadata.
pub const BACKUP_DENY: &[&str] = &[
    "/run",
    "/etc/credstore",
    "/etc/credstore.encrypted",
    "/var/lib/docker",
];

/// Refusal reason for every path rule.
pub const PATH_DENIED: &str = "path_denied";

/// `Refused{reason:"path_denied", detail}`.
#[must_use]
pub fn path_denied(detail: &str) -> AgentError {
    AgentError::Refused(Refusal {
        reason: PATH_DENIED.to_owned(),
        detail: detail.to_owned(),
    })
}

fn normal_components(p: &Path) -> Vec<&std::ffi::OsStr> {
    p.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect()
}

/// Whether `p` is at or under `/var/lib/docker/volumes/<name>/_data`.
fn is_docker_volume_data(p: &Path) -> bool {
    let c = normal_components(p);
    p.is_absolute()
        && c.len() >= 6
        && c[0] == "var"
        && c[1] == "lib"
        && c[2] == "docker"
        && c[3] == "volumes"
        && c[5] == "_data"
}

/// Whether the agent refuses `p` as a backup source.
#[must_use]
pub fn denied(p: &Path) -> bool {
    is_denied(p, ALWAYS_DENY) || (is_denied(p, BACKUP_DENY) && !is_docker_volume_data(p))
}

/// [`ALWAYS_DENY`] then [`BACKUP_DENY`], as reported by `BackupRoots`.
#[must_use]
pub fn deny_list() -> Vec<String> {
    ALWAYS_DENY
        .iter()
        .chain(BACKUP_DENY)
        .map(|s| (*s).to_owned())
        .collect()
}

fn open_error_detail(e: &io::Error) -> &'static str {
    match e.raw_os_error().map(Errno::from_raw) {
        Some(Errno::ELOOP | Errno::EXDEV) => "symlink_or_escape",
        _ => match e.kind() {
            io::ErrorKind::NotFound => "not_found",
            io::ErrorKind::InvalidInput => "not_file_or_dir",
            _ => "unreadable",
        },
    }
}

/// Validate `p`, check the deny lists, open it beneath its root (a directory
/// or a regular file; no symlink anywhere in `rel`) and return its canonical
/// absolute path.
///
/// The deny check runs on the lexical path before any filesystem call and
/// again on the canonical root.
///
/// # Errors
/// `Refused{reason:"path_denied"}` with `detail` one of `unknown_root`,
/// `invalid`, `deny_list`, `root_unavailable`, `symlink_or_escape`,
/// `not_found`, `not_file_or_dir`, `unreadable`.
pub fn resolve(roots: &AgentRoots, p: &RootedPath) -> Result<PathBuf, AgentError> {
    let root = roots
        .backup_roots
        .get(usize::from(p.root_id))
        .ok_or_else(|| path_denied("unknown_root"))?;
    p.validate().map_err(|_| path_denied("invalid"))?;
    if denied(&root.join(&p.rel)) {
        return Err(path_denied("deny_list"));
    }
    let mut canonical = fs::canonicalize(root).map_err(|_| path_denied("root_unavailable"))?;
    for c in normal_components(Path::new(&p.rel)) {
        canonical.push(c);
    }
    if denied(&canonical) {
        return Err(path_denied("deny_list"));
    }
    let dir = OpenOptions::new().read(true).directory(true);
    let opened = match open_beneath(root, p, &dir) {
        Err(e)
            if e.raw_os_error() == Some(Errno::ENOTDIR as i32)
                || e.kind() == io::ErrorKind::InvalidInput =>
        {
            open_beneath(root, p, &OpenOptions::new().read(true))
        }
        other => other,
    };
    opened
        .map(|_| canonical)
        .map_err(|e| path_denied(open_error_detail(&e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_exception_is_component_wise() {
        assert!(is_docker_volume_data(Path::new(
            "/var/lib/docker/volumes/v/_data"
        )));
        assert!(!is_docker_volume_data(Path::new(
            "/var/lib/docker/volumes/v/_datax"
        )));
        assert!(!is_docker_volume_data(Path::new(
            "var/lib/docker/volumes/v/_data"
        )));
        assert!(!is_docker_volume_data(Path::new(
            "/var/lib/docker/volumes/_data"
        )));
    }

    #[test]
    fn deny_list_is_always_then_backup() {
        let l = deny_list();
        assert_eq!(l.len(), ALWAYS_DENY.len() + BACKUP_DENY.len());
        assert_eq!(l[0], ALWAYS_DENY[0]);
        assert_eq!(l.last().map(String::as_str), Some("/var/lib/docker"));
    }
}
