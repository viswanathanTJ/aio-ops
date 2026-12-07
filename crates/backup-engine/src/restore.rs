//! Streaming restore, moved unchanged from the Task 1 spike so the spike
//! harness (`tests/spike.rs`, `scripts/m4-spike.sh`) keeps working. Task 3
//! owns it and hardens it per ruling R-RESTORE (symlinks, special files,
//! ownership, no following of pre-existing symlinks in the target). It
//! never calls rustic_core's own `restore` (about 1 GB RSS, and it panics on
//! backend errors).

use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use rustic_core::{
    ErrorKind, IndexedFull, LsOptions, OpenStatus, Repository, RusticError, RusticResult,
    repofile::{Node, NodeType, SnapshotFile},
};

fn restore_file(repo: &Repository<impl IndexedFull>, path: &Path, node: &Node) -> RusticResult<()> {
    let io = |msg: &'static str| {
        move |err: std::io::Error| RusticError::with_source(ErrorKind::InputOutput, msg, err)
    };
    let mut f = File::create(path).map_err(io("Creating a file failed."))?;
    let mut w = std::io::BufWriter::with_capacity(1 << 16, &mut f);
    repo.dump(node, &mut w)?;
    w.flush().map_err(io("Writing a file failed."))?;
    drop(w);
    set_meta(&f, node).map_err(io("Setting file metadata failed."))
}

fn set_meta(f: &File, node: &Node) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = node.meta.mode {
        f.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))?;
    }
    if let Some(mtime) = node.meta.mtime {
        f.set_modified(std::time::SystemTime::from(mtime))?;
    }
    Ok(())
}

/// Restores the whole snapshot tree into `dest` with a bounded memory peak:
/// `workers` threads each stream one file at a time through
/// `Repository::dump`. Restores regular files and directories with mode and
/// mtime only.
///
/// # Errors
/// If reading the repo or writing `dest` fails.
pub fn restore_streaming(
    repo: Repository<OpenStatus>,
    snap: &SnapshotFile,
    dest: &Path,
    workers: usize,
) -> RusticResult<()> {
    let repo = repo.to_indexed()?;
    let root = repo.node_from_snapshot_and_path(snap, "")?;
    let io = |msg: &'static str| {
        move |err: std::io::Error| RusticError::with_source(ErrorKind::InputOutput, msg, err)
    };
    std::fs::create_dir_all(dest).map_err(io("Creating the restore target failed."))?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<(PathBuf, Node)>(workers.max(1) * 4);
    let rx = std::sync::Mutex::new(rx);
    let mut dirs = Vec::new();
    let failed = AtomicBool::new(false);
    std::thread::scope(|s| -> RusticResult<()> {
        let handles: Vec<_> = (0..workers.max(1))
            .map(|_| {
                s.spawn(|| -> RusticResult<()> {
                    let mut result = Ok(());
                    loop {
                        let next = rx
                            .lock()
                            .map_err(|_| {
                                RusticError::new(ErrorKind::Internal, "Restore queue poisoned.")
                            })?
                            .recv();
                        let Ok((path, node)) = next else {
                            return result;
                        };
                        // After a failure keep draining, so the feeder never blocks.
                        if result.is_ok() {
                            result = restore_file(&repo, &path, &node);
                            if result.is_err() {
                                failed.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                })
            })
            .collect();
        let feed = (|| -> RusticResult<()> {
            for item in repo.ls(&root, &LsOptions::default())? {
                let (rel, node) = item?;
                let path = dest.join(&rel);
                match node.node_type {
                    NodeType::Dir => {
                        std::fs::create_dir_all(&path)
                            .map_err(io("Creating a directory failed."))?;
                        dirs.push((path, node));
                    }
                    NodeType::File
                        if failed.load(Ordering::Relaxed) || tx.send((path, node)).is_err() =>
                    {
                        break;
                    }
                    _ => {}
                }
            }
            Ok(())
        })();
        drop(tx);
        for h in handles {
            h.join()
                .map_err(|_| RusticError::new(ErrorKind::Internal, "Restore worker panicked."))??;
        }
        feed
    })?;
    // Directory metadata last, deepest first, so file writes do not bump it.
    for (path, node) in dirs.iter().rev() {
        let f = File::open(path).map_err(io("Opening a directory failed."))?;
        set_meta(&f, node).map_err(io("Setting directory metadata failed."))?;
    }
    Ok(())
}
