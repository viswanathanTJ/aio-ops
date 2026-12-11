//! Streaming restore (ruling R-RESTORE). Every regular file streams through
//! `Repository::dump` one at a time per worker, so memory stays bounded; it
//! never calls rustic_core's own `restore` (about 1 GB RSS, and it panics on
//! backend errors).
//!
//! Safety against the target's existing contents: every path is resolved
//! from a directory fd one component at a time with `O_NOFOLLOW`, so a
//! symlink already in the target is never followed (where the snapshot
//! needs a directory, the restore fails). Files are written to a fresh
//! `O_EXCL` temp file and renamed over the final name, so an existing
//! fifo, hard link, symlink or file there is replaced, never written
//! through. Symlinks from the snapshot are recreated as symlinks; devices,
//! fifos and sockets are skipped and listed in the report. Metadata is set
//! by fd: owner (only when running as root), then mode (chown clears
//! setuid), then times.

use std::{
    ffi::OsStr,
    fs::File,
    io::Write,
    os::fd::OwnedFd,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use rustic_core::{
    IndexedFull, LsOptions, OpenStatus, Repository,
    repofile::{Metadata, Node, NodeType, SnapshotFile},
};
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, Timespec, Timestamps},
    io::Errno,
    process::{Gid, Uid},
};

use crate::error::EngineError;

/// Cancel checks and progress counters for a restore.
pub(crate) trait Watch: Sync {
    /// True once the restore must stop.
    fn cancelled(&self) -> bool;
    /// Adds finished files and written bytes.
    fn add(&self, files: u64, bytes: u64);
}

impl Watch for () {
    fn cancelled(&self) -> bool {
        false
    }
    fn add(&self, _files: u64, _bytes: u64) {}
}

/// What a restore did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Entries not recreated (snapshot-relative path, reason).
    pub skipped: Vec<(PathBuf, &'static str)>,
}

/// Restores the whole snapshot tree into `dest` (created when missing) with
/// `workers` streaming threads.
///
/// # Errors
/// If reading the repo or writing `dest` fails, or when an existing entry
/// in `dest` is a symlink where the snapshot needs a directory or file.
pub fn restore_streaming(
    repo: Repository<OpenStatus>,
    snap: &SnapshotFile,
    dest: &Path,
    workers: usize,
) -> Result<RestoreReport, EngineError> {
    restore_with(repo, snap, dest, workers, &())
}

pub(crate) fn restore_with(
    repo: Repository<OpenStatus>,
    snap: &SnapshotFile,
    dest: &Path,
    workers: usize,
    watch: &dyn Watch,
) -> Result<RestoreReport, EngineError> {
    let rerr = |e: Box<rustic_core::RusticError>| EngineError::from_rustic(&e);
    let repo = repo.to_indexed().map_err(rerr)?;
    let root_node = repo.node_from_snapshot_and_path(snap, "").map_err(rerr)?;
    std::fs::create_dir_all(dest).map_err(|e| ioerr("creating the restore target", dest, e))?;
    // The root itself is never followed: a symlinked target is refused.
    let root = rustix::fs::open(
        dest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| ioerr("opening the restore target", dest, e.into()))?;
    let as_root = rustix::process::geteuid().is_root();
    let workers = workers.max(1);

    let (tx, rx) = std::sync::mpsc::sync_channel::<(PathBuf, Node)>(workers * 4);
    let rx = std::sync::Mutex::new(rx);
    let failed = AtomicBool::new(false);
    let mut dirs = Vec::new();
    let mut report = RestoreReport::default();
    std::thread::scope(|s| -> Result<(), EngineError> {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| -> Result<(), EngineError> {
                    let mut result = Ok(());
                    loop {
                        let next = rx
                            .lock()
                            .map_err(|_| EngineError::Io("restore queue poisoned".into()))?
                            .recv();
                        let Ok((rel, node)) = next else {
                            return result;
                        };
                        // After a failure keep draining, so the feeder never blocks.
                        if result.is_ok() {
                            result = restore_file(&repo, &root, &rel, &node, as_root, watch);
                            if result.is_err() {
                                failed.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                })
            })
            .collect();
        let feed = (|| -> Result<(), EngineError> {
            for item in repo.ls(&root_node, &LsOptions::default()).map_err(rerr)? {
                if failed.load(Ordering::Relaxed) || watch.cancelled() {
                    break;
                }
                let (rel, node) = item.map_err(rerr)?;
                let comps = components(&rel)?;
                if comps.is_empty() {
                    continue;
                }
                match &node.node_type {
                    NodeType::Dir => {
                        make_dir(&root, &comps).map_err(|e| ioerr("creating", &rel, e))?;
                        dirs.push((rel, node));
                    }
                    NodeType::File => {
                        if tx.send((rel, node)).is_err() {
                            break;
                        }
                    }
                    NodeType::Symlink { .. } => {
                        make_symlink(&root, &comps, &node, as_root)
                            .map_err(|e| ioerr("creating the symlink", &rel, e))?;
                    }
                    NodeType::Dev { .. } | NodeType::Chardev { .. } => {
                        report.skipped.push((rel, "device not restored"));
                    }
                    NodeType::Fifo => report.skipped.push((rel, "fifo not restored")),
                    NodeType::Socket => report.skipped.push((rel, "socket not restored")),
                }
            }
            Ok(())
        })();
        drop(tx);
        let mut worker_res = Ok(());
        for h in handles {
            let r = h
                .join()
                .map_err(|_| EngineError::Io("a restore worker panicked".into()))
                .and_then(|r| r);
            if worker_res.is_ok() {
                worker_res = r;
            }
        }
        worker_res.and(feed)
    })?;
    if watch.cancelled() {
        return Err(EngineError::Cancelled);
    }
    // Directory metadata last, deepest first, so file writes do not bump it.
    for (rel, node) in dirs.iter().rev() {
        let comps = components(rel)?;
        let fd = open_dir(&root, &comps).map_err(|e| ioerr("opening", rel, e))?;
        set_meta_fd(&fd, &node.meta, as_root).map_err(|e| ioerr("setting metadata of", rel, e))?;
    }
    Ok(report)
}

fn ioerr(what: &str, path: &Path, e: std::io::Error) -> EngineError {
    let hint = if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) {
        " (an existing symlink is in the way; it is never followed)"
    } else {
        ""
    };
    EngineError::io(format!("{what} {}: {e}{hint}", path.display()))
}

/// The normal components of a snapshot-relative path; anything else
/// (absolute, `..`, `.`) would escape the target and is refused.
fn components(rel: &Path) -> Result<Vec<&OsStr>, EngineError> {
    rel.components()
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(EngineError::Format(format!(
                "unsafe path in snapshot: {}",
                rel.display()
            ))),
        })
        .collect()
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Opens the directory `comps` under `root` without following symlinks.
fn open_dir(root: &OwnedFd, comps: &[&OsStr]) -> std::io::Result<OwnedFd> {
    let mut fd = rustix::fs::openat(root, ".", DIR_FLAGS, Mode::empty())?;
    for c in comps {
        fd = rustix::fs::openat(&fd, *c, DIR_FLAGS, Mode::empty())?;
    }
    Ok(fd)
}

/// The parent dir fd of `comps` and the last component.
fn parent<'a>(root: &OwnedFd, comps: &[&'a OsStr]) -> std::io::Result<(OwnedFd, &'a OsStr)> {
    let (name, dirs) = comps
        .split_last()
        .ok_or_else(|| std::io::Error::other("empty path"))?;
    Ok((open_dir(root, dirs)?, name))
}

fn make_dir(root: &OwnedFd, comps: &[&OsStr]) -> std::io::Result<()> {
    let (dir, name) = parent(root, comps)?;
    match rustix::fs::mkdirat(&dir, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    // Fails with ELOOP / ENOTDIR when the existing entry is not a real dir.
    rustix::fs::openat(&dir, name, DIR_FLAGS, Mode::empty())?;
    Ok(())
}

/// Replaces an existing file or symlink at the name; never a directory.
fn make_symlink(
    root: &OwnedFd,
    comps: &[&OsStr],
    node: &Node,
    as_root: bool,
) -> std::io::Result<()> {
    let (dir, name) = parent(root, comps)?;
    match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {
            return Err(std::io::Error::other("a directory is in the way"));
        }
        Ok(_) => rustix::fs::unlinkat(&dir, name, AtFlags::empty())?,
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::fs::symlinkat(node.node_type.to_link(), &dir, name)?;
    if as_root && let Some((uid, gid)) = owner(&node.meta) {
        rustix::fs::chownat(&dir, name, Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW)?;
    }
    if let Some(times) = times(&node.meta) {
        rustix::fs::utimensat(&dir, name, &times, AtFlags::SYMLINK_NOFOLLOW)?;
    }
    Ok(())
}

fn restore_file(
    repo: &Repository<impl IndexedFull>,
    root: &OwnedFd,
    rel: &Path,
    node: &Node,
    as_root: bool,
    watch: &dyn Watch,
) -> Result<(), EngineError> {
    let comps = components(rel)?;
    let (dir, name) = parent(root, &comps).map_err(|e| ioerr("opening the parent of", rel, e))?;
    // A fresh temp file (O_EXCL, never an existing inode), renamed over the
    // final name: whatever was there (fifo, hard link, symlink, file) is
    // replaced, never opened or written through.
    let tmp = temp_name().map_err(|e| ioerr("naming a temp file for", rel, e))?;
    let fd = rustix::fs::openat(
        &dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| ioerr("creating", rel, e.into()))?;
    let res = write_and_rename(
        repo,
        File::from(fd),
        &dir,
        &tmp,
        name,
        rel,
        node,
        as_root,
        watch,
    );
    if res.is_err() {
        let _ = rustix::fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
    }
    res?;
    watch.add(1, 0);
    Ok(())
}

/// `.aio-restore-<random>.tmp`.
fn temp_name() -> std::io::Result<String> {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).map_err(|e| std::io::Error::other(e.to_string()))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(".aio-restore-{hex}.tmp"))
}

#[allow(clippy::too_many_arguments)]
fn write_and_rename(
    repo: &Repository<impl IndexedFull>,
    mut f: File,
    dir: &OwnedFd,
    tmp: &str,
    name: &OsStr,
    rel: &Path,
    node: &Node,
    as_root: bool,
    watch: &dyn Watch,
) -> Result<(), EngineError> {
    {
        let mut w = std::io::BufWriter::with_capacity(
            1 << 16,
            Counting {
                inner: &mut f,
                watch,
            },
        );
        if let Err(e) = repo.dump(node, &mut w) {
            if watch.cancelled() {
                return Err(EngineError::Cancelled);
            }
            return Err(EngineError::from_rustic(&e));
        }
        w.flush().map_err(|e| ioerr("writing", rel, e))?;
    }
    set_meta_fd(&f, &node.meta, as_root).map_err(|e| ioerr("setting metadata of", rel, e))?;
    drop(f);
    rustix::fs::renameat(dir, tmp, dir, name).map_err(|e| ioerr("replacing", rel, e.into()))?;
    Ok(())
}

/// Counts written bytes and stops on cancel.
struct Counting<'a, W> {
    inner: W,
    watch: &'a dyn Watch,
}

impl<W: Write> Write for Counting<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.watch.cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        let n = self.inner.write(buf)?;
        self.watch.add(0, n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn owner(meta: &Metadata) -> Option<(Uid, Gid)> {
    match (meta.uid, meta.gid) {
        (Some(u), Some(g)) if u != u32::MAX && g != u32::MAX => {
            Some((Uid::from_raw(u), Gid::from_raw(g)))
        }
        _ => None,
    }
}

fn times(meta: &Metadata) -> Option<Timestamps> {
    // jiff gives a negative sub-second part before 1970; timespec needs
    // 0 <= tv_nsec < 1e9.
    let ts = |t: &rustic_core::jiff::Timestamp| {
        let (mut sec, mut nsec) = (t.as_second(), i64::from(t.subsec_nanosecond()));
        if nsec < 0 {
            sec -= 1;
            nsec += 1_000_000_000;
        }
        Timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        }
    };
    let m = meta.mtime.as_ref()?;
    Some(Timestamps {
        last_access: meta.atime.as_ref().map_or_else(|| ts(m), ts),
        last_modification: ts(m),
    })
}

/// Unix permission bits (with setuid, setgid, sticky) from the Go file
/// mode restic stores.
fn unix_mode(go_mode: u32) -> u32 {
    const GO_SETUID: u32 = 1 << 23;
    const GO_SETGID: u32 = 1 << 22;
    const GO_STICKY: u32 = 1 << 20;
    let mut mode = go_mode & 0o777;
    if go_mode & GO_SETUID != 0 {
        mode |= 0o4000;
    }
    if go_mode & GO_SETGID != 0 {
        mode |= 0o2000;
    }
    if go_mode & GO_STICKY != 0 {
        mode |= 0o1000;
    }
    mode
}

/// Owner (root only), then mode, then times, all by fd.
fn set_meta_fd(fd: impl std::os::fd::AsFd, meta: &Metadata, as_root: bool) -> std::io::Result<()> {
    let fd = fd.as_fd();
    if as_root && let Some((uid, gid)) = owner(meta) {
        rustix::fs::fchown(fd, Some(uid), Some(gid))?;
    }
    if let Some(mode) = meta.mode {
        rustix::fs::fchmod(fd, Mode::from_raw_mode(unix_mode(mode)))?;
    }
    if let Some(times) = times(meta) {
        rustix::fs::futimens(fd, &times)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_mode_bits_map() {
        assert_eq!(unix_mode(0o755), 0o755);
        assert_eq!(unix_mode((1 << 23) | 0o755), 0o4755);
        assert_eq!(unix_mode((1 << 22) | (1 << 20) | 0o700), 0o3700);
        // Type bits (dir) are dropped.
        assert_eq!(unix_mode((1 << 31) | 0o750), 0o750);
    }

    #[test]
    fn pre_1970_times_are_valid_timespecs() {
        let at = |s, n| Metadata {
            mtime: Some(rustic_core::jiff::Timestamp::new(s, n).unwrap()),
            ..Metadata::default()
        };
        let t = times(&at(-10, -250_000_000)).unwrap().last_modification;
        assert_eq!((t.tv_sec, t.tv_nsec), (-11, 750_000_000));
        let meta = at(5, 1);
        let t = times(&meta).unwrap().last_access;
        assert_eq!((t.tv_sec, t.tv_nsec), (5, 1));
    }

    #[test]
    fn unsafe_paths_refused() {
        assert!(components(Path::new("/etc/passwd")).is_err());
        assert!(components(Path::new("a/../../b")).is_err());
        assert_eq!(components(Path::new("a/b")).unwrap().len(), 2);
    }
}
