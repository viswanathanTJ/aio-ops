//! [`RepoEngine`] over rustic_core 0.14.
//!
//! - rustic_core is synchronous and its backend drives a blocking opendal
//!   operator (which must not run inside an async context), so every
//!   operation runs in `spawn_blocking`.
//! - Progress and cancel cross back by request and reply: the blocking side
//!   asks (at most every [`ASK_EVERY`], and always before a repository
//!   write) and waits; the async side calls `Progress::report` and answers
//!   with `Progress::cancelled`. Once cancelled, every write through the
//!   gate fails, so no snapshot is saved; a dropped future counts as
//!   cancelled.
//! - Storage is reached only through [`crate::backend`]'s rustic_core
//!   backend (behind the gate) and its `locks/` accessor.
//! - The repository password stays in a `SecretString`. rustic_core's
//!   `Credentials::Password(String)` is built at the call, used once and
//!   zeroized (ruling R-PASSWORD; rustic_core's own internal copies are an
//!   accepted residual risk, ADR 0010).
//! - Threads: rustic_core's own (archiver, packer, pariter) plus at most
//!   [`RESTORE_WORKERS`] restore threads and one lock refresher; the CPU cap
//!   is the worker's (ruling R-CPU).

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use aio_ops_proto::secret::SecretString;
use bytes::Bytes;
use rustic_core::{
    BackupOptions, BytesList, ConfigOptions, Credentials, Excludes, FileType, Id, KeyOptions,
    LocalSource, LocalSourceFilterOptions, LocalSourceSaveOptions, NoProgressBars, OpenStatus,
    PathList, ReadBackend, ReadSource, ReadSourceEntry, ReadSourceOpen, Repository,
    RepositoryBackends, RepositoryOptions, RusticError, RusticResult, SnapshotOptions,
    WriteBackend, jiff,
    repofile::{KeyId, MasterKey, SnapshotFile, SnapshotId},
};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use zeroize::Zeroize;

use crate::{
    backend::backend_with_locks,
    config::DestinationConfig,
    engine::{
        KEEP_FOREVER_TAG, KeepPolicy, Progress, RepoEngine, RepoHandle, SnapshotInfo,
        SnapshotOutcome, SnapshotRequest,
    },
    error::EngineError,
    keep::keep_options,
    lock::{Locks, lock_key},
    operator,
    restore::{Watch, restore_with},
};

/// Longest gap between progress/cancel questions while data flows.
const ASK_EVERY: Duration = Duration::from_millis(100);
/// Streaming restore threads (each holds one file's blobs at a time).
pub(crate) const RESTORE_WORKERS: usize = 4;
/// Key hostname for keys the engine creates.
const KEY_HOST: &str = "aio-ops";

/// The rustic_core engine.
#[derive(Clone, Copy, Debug, Default)]
pub struct RusticEngine;

impl RusticEngine {
    /// Opens a repository that already exists; never initialises one (as
    /// [`RepoEngine::open_or_init`] does) and never creates a local dir.
    /// Used by `aio-ops backup recover`.
    ///
    /// # Errors
    /// [`EngineError::NotFound`] when the destination holds no repository
    /// `config`; otherwise as `open_or_init`.
    pub async fn open_existing(
        &self,
        cfg: &DestinationConfig,
        password: &SecretString,
        cache_dir: &Path,
    ) -> Result<RepoHandle, EngineError> {
        let (cfg, password, cache_dir) = (cfg.clone(), password.clone(), cache_dir.to_path_buf());
        blocking(move || open_or_init_blocking(&cfg, &password, &cache_dir, false)).await
    }
}

/// What a [`RepoHandle`] holds.
pub(crate) struct Inner {
    backends: RepositoryBackends,
    opts: RepositoryOptions,
    gate: Arc<Gate>,
    locks: Locks,
    /// The master key: each operation opens a fresh `Repository` with it
    /// (no KDF), as rustic_core's open repositories are not `Clone` and
    /// indexing consumes them. Zeroized on drop.
    key: MasterKey,
    /// The key file the handle was opened with (or switched to).
    key_id: Mutex<Option<KeyId>>,
    /// Serialises operations on one handle (the gate has one controller).
    busy: Mutex<()>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        zeroize_master(&mut self.key);
    }
}

fn zeroize_master(k: &mut MasterKey) {
    k.encrypt.zeroize();
    k.mac.k.zeroize();
    k.mac.r.zeroize();
}

impl Inner {
    fn repo(&self) -> Result<Repository<OpenStatus>, EngineError> {
        let creds = Credentials::Masterkey(self.key.clone());
        let repo = Repository::new_with_progress(&self.opts, &self.backends, NoProgressBars)
            .and_then(|r| r.open(&creds));
        if let Credentials::Masterkey(mut k) = creds {
            zeroize_master(&mut k);
        }
        repo.map_err(rerr)
    }

    fn busy(&self) -> MutexGuard<'_, ()> {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn rerr(e: Box<RusticError>) -> EngineError {
    EngineError::from_rustic(&e)
}

/// Runs `f` with a `Credentials` built from `pw`, then zeroizes it.
fn with_password<R>(pw: &str, f: impl FnOnce(&Credentials) -> R) -> R {
    let creds = Credentials::password(pw);
    let out = f(&creds);
    if let Credentials::Password(mut s) = creds {
        s.zeroize();
    }
    out
}

// ------------------------------------------------------- progress bridge

enum Ask {
    Report {
        files: u64,
        bytes: u64,
        reply: std::sync::mpsc::SyncSender<bool>,
    },
    Skipped {
        path: String,
        reason: &'static str,
    },
}

/// The blocking side's handle on the caller's `Progress`.
#[derive(Clone)]
pub(crate) struct Ctl {
    tx: UnboundedSender<Ask>,
    cancel: Arc<AtomicBool>,
    files: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
    last: Arc<Mutex<Instant>>,
}

impl Ctl {
    /// Reports progress and asks whether to stop. Rate-limited unless
    /// `force`; once true, true for good.
    fn check(&self, force: bool) -> bool {
        if self.cancel.load(Ordering::SeqCst) {
            return true;
        }
        {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            if !force && last.elapsed() < ASK_EVERY {
                return false;
            }
            *last = Instant::now();
        }
        let (reply, answer) = std::sync::mpsc::sync_channel(1);
        let asked = self.tx.send(Ask::Report {
            files: self.files.load(Ordering::SeqCst),
            bytes: self.bytes.load(Ordering::SeqCst),
            reply,
        });
        // A dropped receiver means the caller is gone: stop.
        let stop = asked.is_err() || answer.recv().unwrap_or(true);
        if stop {
            self.cancel.store(true, Ordering::SeqCst);
        }
        stop
    }

    fn skipped(&self, path: String, reason: &'static str) {
        let _ = self.tx.send(Ask::Skipped { path, reason });
    }
}

impl Watch for Ctl {
    fn cancelled(&self) -> bool {
        self.check(false)
    }

    fn add(&self, files: u64, bytes: u64) {
        self.files.fetch_add(files, Ordering::SeqCst);
        self.bytes.fetch_add(bytes, Ordering::SeqCst);
    }
}

/// Runs `f` on a blocking thread, serving its progress questions. Returns
/// the result and whether the operation was cancelled.
async fn run_with_progress<T: Send + 'static>(
    p: &dyn Progress,
    f: impl FnOnce(Ctl) -> Result<T, EngineError> + Send + 'static,
) -> (Result<T, EngineError>, bool) {
    let (tx, mut rx) = unbounded_channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let ctl = Ctl {
        tx,
        cancel: cancel.clone(),
        files: Arc::default(),
        bytes: Arc::default(),
        last: Arc::new(Mutex::new(Instant::now())),
    };
    let handle = tokio::task::spawn_blocking(move || f(ctl));
    // Ends when the blocking side has dropped every `Ctl`.
    while let Some(ask) = rx.recv().await {
        match ask {
            Ask::Report {
                files,
                bytes,
                reply,
            } => {
                p.report(files, bytes);
                let _ = reply.send(p.cancelled());
            }
            Ask::Skipped { path, reason } => p.skipped(&path, reason),
        }
    }
    let res = match handle.await {
        Ok(r) => r,
        Err(e) => Err(EngineError::Io(format!("the engine task failed: {e}"))),
    };
    (res, cancel.load(Ordering::SeqCst))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, EngineError> + Send + 'static,
) -> Result<T, EngineError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| EngineError::Io(format!("the engine task failed: {e}")))?
}

// ---------------------------------------------------------------- the gate

/// Holds the current operation's controller; every backend write asks it.
#[derive(Default)]
pub(crate) struct Gate {
    ctl: Mutex<Option<Ctl>>,
}

impl Gate {
    fn check(&self, force: bool) -> bool {
        let ctl = self
            .ctl
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        ctl.is_some_and(|c| c.check(force))
    }

    /// Installs `ctl` until the guard drops.
    fn scoped(&self, ctl: Ctl) -> GateGuard<'_> {
        *self.ctl.lock().unwrap_or_else(PoisonError::into_inner) = Some(ctl);
        GateGuard(self)
    }
}

struct GateGuard<'a>(&'a Gate);

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        *self.0.ctl.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// The opendal backend behind the gate: writes and removes fail once the
/// operation is cancelled; reads poll the cancel flag (rate-limited).
#[derive(Clone)]
struct GateBackend {
    inner: Arc<dyn WriteBackend>,
    gate: Arc<Gate>,
}

impl std::fmt::Debug for GateBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateBackend").finish_non_exhaustive()
    }
}

fn cancelled_err() -> Box<RusticError> {
    RusticError::with_source(
        rustic_core::ErrorKind::Backend,
        "The operation was cancelled.",
        EngineError::Cancelled,
    )
}

impl ReadBackend for GateBackend {
    fn location(&self) -> String {
        self.inner.location()
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        self.inner.list_with_size(tpe)
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        if self.gate.check(false) {
            return Err(cancelled_err());
        }
        self.inner.read_full(tpe, id)
    }

    fn read_partial(
        &self,
        tpe: FileType,
        id: &Id,
        cacheable: bool,
        offset: u32,
        length: u32,
    ) -> RusticResult<Bytes> {
        if self.gate.check(false) {
            return Err(cancelled_err());
        }
        self.inner.read_partial(tpe, id, cacheable, offset, length)
    }

    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        self.inner.warmup_path(tpe, id)
    }
}

impl WriteBackend for GateBackend {
    fn create(&self) -> RusticResult<()> {
        self.inner.create()
    }

    fn write_bytes(
        &self,
        tpe: FileType,
        id: &Id,
        cacheable: bool,
        content: BytesList,
    ) -> RusticResult<()> {
        if self.gate.check(true) {
            return Err(cancelled_err());
        }
        self.inner.write_bytes(tpe, id, cacheable, content)
    }

    fn remove(&self, tpe: FileType, id: &Id, cacheable: bool) -> RusticResult<()> {
        if self.gate.check(true) {
            return Err(cancelled_err());
        }
        self.inner.remove(tpe, id, cacheable)
    }
}

// ------------------------------------------------------ the watched source

/// A backup source that counts files and bytes and stops on cancel: the
/// walk ends and reads fail, and the gate then refuses the snapshot write.
struct Watched<S> {
    inner: S,
    ctl: Ctl,
}

impl<S: ReadSource> ReadSource for Watched<S>
where
    S::Open: Send,
    S::Iter: Send,
{
    type Open = WatchedOpen<S::Open>;
    type Iter = WatchedIter<S::Iter>;

    fn size(&self) -> RusticResult<Option<u64>> {
        self.inner.size()
    }

    fn entries(&self) -> Self::Iter {
        WatchedIter {
            inner: self.inner.entries(),
            ctl: self.ctl.clone(),
        }
    }
}

struct WatchedIter<I> {
    inner: I,
    ctl: Ctl,
}

impl<O, I: Iterator<Item = RusticResult<ReadSourceEntry<O>>>> Iterator for WatchedIter<I> {
    type Item = RusticResult<ReadSourceEntry<WatchedOpen<O>>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ctl.check(false) {
            return None;
        }
        let ctl = &self.ctl;
        self.inner.next().map(|r| {
            r.map(|e| ReadSourceEntry {
                path: e.path,
                node: e.node,
                open: e.open.map(|o| WatchedOpen {
                    inner: o,
                    ctl: ctl.clone(),
                }),
            })
        })
    }
}

struct WatchedOpen<O> {
    inner: O,
    ctl: Ctl,
}

impl<O: ReadSourceOpen> ReadSourceOpen for WatchedOpen<O> {
    type Reader = WatchedReader<O::Reader>;

    fn open(self) -> RusticResult<Self::Reader> {
        let inner = self.inner.open()?;
        self.ctl.add(1, 0);
        Ok(WatchedReader {
            inner,
            ctl: self.ctl,
        })
    }
}

struct WatchedReader<R> {
    inner: R,
    ctl: Ctl,
}

impl<R: std::io::Read> std::io::Read for WatchedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.ctl.check(false) {
            return Err(std::io::Error::other("cancelled"));
        }
        let n = self.inner.read(buf)?;
        self.ctl.add(0, n as u64);
        Ok(n)
    }
}

// ------------------------------------------------------------- operations

fn info(s: &SnapshotFile) -> SnapshotInfo {
    let sum = s.summary.as_ref();
    SnapshotInfo {
        restic_id: s.id.to_hex().to_string(),
        time: s.time.timestamp().as_second(),
        paths: s.paths.iter().cloned().collect(),
        tags: s.tags.iter().cloned().collect(),
        bytes_total: sum.map_or(0, |m| m.total_bytes_processed),
        bytes_new: sum.map_or(0, |m| m.data_added),
        files: sum.map_or(0, |m| m.total_files_processed),
        error_count: sum.map_or(0, |m| m.error_count),
    }
}

fn open_or_init_blocking(
    cfg: &DestinationConfig,
    password: &SecretString,
    cache_dir: &Path,
    init: bool,
) -> Result<RepoHandle, EngineError> {
    // The fs operator creates a missing dir: an open-only call must not.
    if let (false, DestinationConfig::Local { path }) = (init, cfg)
        && !path.join("config").is_file()
    {
        return Err(EngineError::NotFound);
    }
    let (be, lock_dir) = backend_with_locks(operator(cfg, cache_dir)?)?;
    let gate = Arc::new(Gate::default());
    let be: Arc<dyn WriteBackend> = Arc::new(GateBackend {
        inner: be,
        gate: gate.clone(),
    });
    let backends = RepositoryBackends::new(be, None);
    let opts = RepositoryOptions::default().cache_dir(cache_dir.to_path_buf());
    let fresh = Repository::new_with_progress(&opts, &backends, NoProgressBars).map_err(rerr)?;
    let exists = fresh.config_id().map_err(rerr)?.is_some();
    if !exists && !init {
        return Err(EngineError::NotFound);
    }
    let repo = with_password(password.expose(), |creds| {
        if exists {
            fresh.open(creds)
        } else {
            fresh.init(
                creds,
                &KeyOptions::default().hostname(Some(KEY_HOST.to_string())),
                &ConfigOptions::default(),
            )
        }
    })
    .map_err(rerr)?;
    let key = repo.key();
    let key_id = *repo.key_id();
    drop(repo);
    let inner = Inner {
        locks: Locks::new(lock_dir, lock_key(&key)?),
        backends,
        opts,
        gate,
        key,
        key_id: Mutex::new(key_id),
        busy: Mutex::new(()),
    };
    inner.locks.sweep()?;
    Ok(RepoHandle {
        inner: Arc::new(inner),
    })
}

fn snapshot_blocking(
    inner: &Inner,
    req: &SnapshotRequest,
    ctl: &Ctl,
) -> Result<SnapshotOutcome, EngineError> {
    if req.sources.is_empty() || req.sources.iter().any(|p| !p.is_absolute()) {
        return Err(EngineError::Io(
            "snapshot sources must be absolute paths".into(),
        ));
    }
    let paths = req
        .sources
        .iter()
        .cloned()
        .collect::<PathList>()
        .sanitize()
        .map_err(|e| EngineError::io(format!("invalid source path: {e}")))?;
    let backup_paths: Vec<PathBuf> = paths.paths();
    let path_set: BTreeSet<String> = backup_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    let mut snap_opts = SnapshotOptions::default();
    snap_opts.host = Some(req.host.clone());
    let mut snap = snap_opts.to_snapshot().map_err(rerr)?;
    for t in &req.tags {
        snap.tags.add(t.clone());
    }

    let repo = inner.repo()?;
    // The parent: newest snapshot of this host and these paths carrying
    // every `parent_by_tags` tag. rustic_core's own choice ignores tags, so
    // pick it here and pass it explicitly (or force "no parent").
    let parent = repo
        .get_all_snapshots()
        .map_err(rerr)?
        .into_iter()
        .filter(|s| {
            s.hostname == req.host
                && s.label.is_empty()
                && s.paths.iter().cloned().collect::<BTreeSet<_>>() == path_set
                && req.parent_by_tags.iter().all(|t| s.tags.contains(t))
        })
        .max_by(|a, b| a.time.cmp(&b.time));

    let mut opts = BackupOptions::default();
    opts.parent_opts.skip_if_unchanged = true;
    match &parent {
        Some(p) => opts.parent_opts.parents = vec![p.id.to_hex().to_string()],
        None => opts.parent_opts.force = true,
    }
    opts.excludes = Excludes::default().globs(
        req.excludes
            .iter()
            .map(|g| exclude_glob(g))
            .collect::<Vec<_>>(),
    );
    let src = Watched {
        inner: LocalSource::new(
            LocalSourceSaveOptions::default(),
            &opts.excludes,
            &LocalSourceFilterOptions::default(),
            &backup_paths,
        )
        .map_err(rerr)?,
        ctl: ctl.clone(),
    };
    let snap = repo
        .to_indexed_ids()
        .map_err(rerr)?
        .archive(&opts, &src, snap, &backup_paths)
        .map_err(rerr)?;
    if snap.id == SnapshotId::default() {
        return match parent {
            Some(p) => Ok(SnapshotOutcome::Unchanged {
                parent: p.id.to_hex().to_string(),
            }),
            None => Err(EngineError::Io("the snapshot was not saved".into())),
        };
    }
    Ok(SnapshotOutcome::Saved(info(&snap)))
}

/// An exclude pattern as an ignore-override glob (a bare glob whitelists,
/// `!glob` excludes). The walk sees absolute paths, so a relative pattern
/// with a slash would match nothing; like restic, it matches at any depth.
fn exclude_glob(pattern: &str) -> String {
    if pattern.contains('/') && !pattern.starts_with('/') && !pattern.starts_with("**/") {
        format!("!**/{pattern}")
    } else {
        format!("!{pattern}")
    }
}

fn forget_blocking(
    inner: &Inner,
    group_tag: &str,
    keep: &KeepPolicy,
) -> Result<Vec<String>, EngineError> {
    let Some(keep) = keep_options(keep)? else {
        return Ok(Vec::new());
    };
    inner.locks.with_lock(true, || {
        let repo = inner.repo()?;
        let group: Vec<SnapshotFile> = repo
            .get_all_snapshots()
            .map_err(rerr)?
            .into_iter()
            .filter(|s| s.tags.contains(group_tag) && !s.tags.contains(KEEP_FOREVER_TAG))
            .collect();
        let ids: Vec<SnapshotId> = keep
            .apply(group, &jiff::Zoned::now())
            .map_err(rerr)?
            .into_iter()
            .filter(|f| !f.keep && !f.snapshot.tags.contains(KEEP_FOREVER_TAG))
            .map(|f| f.snapshot.id)
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        repo.delete_snapshots(&ids).map_err(rerr)?;
        Ok(ids.iter().map(|id| id.to_hex().to_string()).collect())
    })
}

fn key_add_blocking(inner: &Inner, new: &SecretString) -> Result<(), EngineError> {
    inner.locks.with_lock(true, || key_add_locked(inner, new))
}

fn key_add_locked(inner: &Inner, new: &SecretString) -> Result<(), EngineError> {
    let repo = inner.repo()?;
    repo.add_key(
        new.expose(),
        &KeyOptions::default().hostname(Some(KEY_HOST.to_string())),
    )
    .map_err(rerr)?;
    // Switch to the new key so the old ones can be removed.
    let reopened = with_password(new.expose(), |creds| {
        Repository::new_with_progress(&inner.opts, &inner.backends, NoProgressBars)
            .and_then(|r| r.open(creds))
    })
    .map_err(rerr)?;
    *inner.key_id.lock().unwrap_or_else(PoisonError::into_inner) = *reopened.key_id();
    Ok(())
}

fn key_remove_others_blocking(inner: &Inner) -> Result<(), EngineError> {
    inner
        .locks
        .with_lock(true, || key_remove_others_locked(inner))
}

fn key_remove_others_locked(inner: &Inner) -> Result<(), EngineError> {
    let repo = inner.repo()?;
    let current = *inner.key_id.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(current) = current else {
        return Err(EngineError::Io(
            "the key in use is unknown; not removing keys".into(),
        ));
    };
    let all: Vec<KeyId> = repo.list::<KeyId>().map_err(rerr)?.collect();
    // Never leave the repo without a key: the key in use must still be
    // there before anything else goes.
    if !all.contains(&current) {
        return Err(EngineError::Io(
            "the key in use is no longer in the repository; not removing keys".into(),
        ));
    }
    let others: Vec<KeyId> = all.into_iter().filter(|k| *k != current).collect();
    for k in &others {
        repo.delete_key(k).map_err(rerr)?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl RepoEngine for RusticEngine {
    async fn open_or_init(
        &self,
        cfg: &DestinationConfig,
        password: &SecretString,
        cache_dir: &Path,
    ) -> Result<RepoHandle, EngineError> {
        let (cfg, password, cache_dir) = (cfg.clone(), password.clone(), cache_dir.to_path_buf());
        blocking(move || open_or_init_blocking(&cfg, &password, &cache_dir, true)).await
    }

    async fn snapshot(
        &self,
        repo: &RepoHandle,
        req: &SnapshotRequest,
        p: &dyn Progress,
    ) -> Result<SnapshotOutcome, EngineError> {
        let (inner, req) = (repo.inner.clone(), req.clone());
        let (res, cancelled) = run_with_progress(p, move |ctl| {
            let _busy = inner.busy();
            if ctl.check(true) {
                return Err(EngineError::Cancelled);
            }
            let _gate = inner.gate.scoped(ctl.clone());
            inner
                .locks
                .with_lock(false, || snapshot_blocking(&inner, &req, &ctl))
        })
        .await;
        match res {
            Ok(SnapshotOutcome::Saved(i)) => Ok(SnapshotOutcome::Saved(i)),
            _ if cancelled => Err(EngineError::Cancelled),
            other => other,
        }
    }

    async fn forget(
        &self,
        repo: &RepoHandle,
        group_tag: &str,
        keep: &KeepPolicy,
    ) -> Result<Vec<String>, EngineError> {
        let (inner, tag, keep) = (repo.inner.clone(), group_tag.to_string(), *keep);
        blocking(move || {
            let _busy = inner.busy();
            forget_blocking(&inner, &tag, &keep)
        })
        .await
    }

    async fn snapshots(
        &self,
        repo: &RepoHandle,
        tag: Option<&str>,
    ) -> Result<Vec<SnapshotInfo>, EngineError> {
        let (inner, tag) = (repo.inner.clone(), tag.map(ToString::to_string));
        blocking(move || {
            let _busy = inner.busy();
            let mut snaps: Vec<SnapshotFile> = inner
                .repo()?
                .get_all_snapshots()
                .map_err(rerr)?
                .into_iter()
                .filter(|s| tag.as_deref().is_none_or(|t| s.tags.contains(t)))
                .collect();
            snaps.sort_by(|a, b| a.time.cmp(&b.time));
            Ok(snaps.iter().map(info).collect())
        })
        .await
    }

    async fn restore(
        &self,
        repo: &RepoHandle,
        restic_id: &str,
        target: &Path,
        p: &dyn Progress,
    ) -> Result<(), EngineError> {
        let (inner, id, target) = (
            repo.inner.clone(),
            restic_id.to_string(),
            target.to_path_buf(),
        );
        let (res, cancelled) = run_with_progress(p, move |ctl| {
            let _busy = inner.busy();
            if ctl.check(true) {
                return Err(EngineError::Cancelled);
            }
            let _gate = inner.gate.scoped(ctl.clone());
            inner.locks.with_lock(false, || {
                let repo = inner.repo()?;
                let snap = repo.get_snapshot_from_str(&id, |_| true).map_err(rerr)?;
                let report = restore_with(repo, &snap, &target, RESTORE_WORKERS, &ctl)?;
                for (path, reason) in report.skipped {
                    ctl.skipped(path.to_string_lossy().into_owned(), reason);
                }
                // A last report with the final counters.
                ctl.check(true);
                Ok(())
            })
        })
        .await;
        match res {
            Err(_) if cancelled => Err(EngineError::Cancelled),
            other => other,
        }
    }

    async fn key_add(&self, repo: &RepoHandle, new: &SecretString) -> Result<(), EngineError> {
        let (inner, new) = (repo.inner.clone(), new.clone());
        blocking(move || {
            let _busy = inner.busy();
            key_add_blocking(&inner, &new)
        })
        .await
    }

    async fn key_remove_others(&self, repo: &RepoHandle) -> Result<(), EngineError> {
        let inner = repo.inner.clone();
        blocking(move || {
            let _busy = inner.busy();
            key_remove_others_blocking(&inner)
        })
        .await
    }

    async fn repo_id(&self, repo: &RepoHandle) -> Result<String, EngineError> {
        let inner = repo.inner.clone();
        blocking(move || Ok(inner.repo()?.config().id.to_hex().to_string())).await
    }
}

#[cfg(test)]
mod tests {
    use super::exclude_glob;

    #[test]
    fn exclude_globs() {
        assert_eq!(exclude_glob("*.log"), "!*.log");
        assert_eq!(exclude_glob("cache/tmp"), "!**/cache/tmp");
        assert_eq!(exclude_glob("/srv/app/tmp"), "!/srv/app/tmp");
        assert_eq!(exclude_glob("**/node_modules"), "!**/node_modules");
    }
}
