//! Go/no-go spike (M4a task 1): `rustic_core` 0.14 over our own opendal
//! 0.59.5 backend, with only the M4a services (fs, s3, sftp, webdav).
//!
//! `OpendalBackend` is ported from `rustic_backend` 0.8.0 `src/opendal.rs`
//! (Copyright the rustic-rs contributors, Apache-2.0 OR MIT), trimmed to the
//! repository backend: no option-map parsing, no throttle, no read source, and
//! a typed builder per service instead of the service registry. Task 2
//! replaces this module with the real engine.

use std::{
    ffi::OsStr,
    fmt,
    fs::File,
    io::Write,
    iter::{Once, once},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use opendal::{
    HttpTransporter, OperationContext, blocking,
    layers::RetryLayer,
    options::{ListOptions, ReadOptions},
    services,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use rustic_core::{
    ALL_FILE_TYPES, BackupOptions, BytesList, CheckOptions, ConfigOptions, Credentials, ErrorKind,
    FileType, Id, KeyOptions, LocalDestination, LsOptions, NoProgressBars, OpenStatus, PathList,
    ReadBackend, ReadSource, ReadSourceEntry, Repository, RepositoryBackends, RepositoryOptions,
    RestoreOptions, RusticError, RusticResult, SnapshotOptions, WriteBackend,
    repofile::{KeyId, Metadata, Node, NodeType, SnapshotFile, SnapshotId},
};

pub use rustic_core::{KeepOptions, jiff};

/// An open repository.
pub type Repo = Repository<OpenStatus>;

const RETRIES: usize = 5;

/// S3 destination settings.
pub struct S3Settings {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub root: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl fmt::Debug for S3Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Settings")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// SFTP destination settings (compile coverage only in the spike).
pub struct SftpSettings {
    pub endpoint: String,
    pub user: String,
    pub key_path: String,
    pub root: String,
}

impl fmt::Debug for SftpSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpSettings")
            .field("endpoint", &self.endpoint)
            .field("user", &self.user)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// WebDAV destination settings (compile coverage only in the spike).
pub struct WebdavSettings {
    pub endpoint: String,
    pub username: String,
    pub password: String,
    pub root: String,
}

impl fmt::Debug for WebdavSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebdavSettings")
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// The four M4a destination kinds.
#[derive(Debug)]
pub enum Destination {
    Fs { root: PathBuf },
    S3(S3Settings),
    Sftp(SftpSettings),
    Webdav(WebdavSettings),
}

/// Limits the calling thread, and every thread it starts afterwards, to at
/// most `max` of the CPUs it may use now (sched_setaffinity). Returns the
/// CPUs kept (>= 1).
///
/// Measurement probe only: set from inside the test process this did NOT
/// bound backup peak RSS (294-332 MB on the G1 fixture vs 150-174 MB with
/// whole-process `taskset`), so it is not the shipped G4 cap. The shipped cap
/// is whole-process affinity from exec time (`AllowedCPUs=`, or the
/// supervisor's `sched_setaffinity` in `pre_exec`); see ADR 0010 Follow-up.
///
/// # Errors
/// If the affinity mask cannot be read or set.
pub fn cap_cpus(max: usize) -> nix::Result<usize> {
    use nix::{
        sched::{CpuSet, sched_getaffinity, sched_setaffinity},
        unistd::Pid,
    };
    let current = sched_getaffinity(Pid::from_raw(0))?;
    let mut set = CpuSet::new();
    let mut kept = 0;
    for cpu in 0..CpuSet::count() {
        if kept >= max.max(1) {
            break;
        }
        if current.is_set(cpu)? {
            set.set(cpu)?;
            kept += 1;
        }
    }
    sched_setaffinity(Pid::from_raw(0), &set)?;
    Ok(kept)
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("aio-ops-opendal")
            .build()
            .expect("tokio runtime")
    })
}

/// The workspace reqwest (rustls without a provider) with ring installed as
/// the process provider, handed to opendal explicitly.
fn http_transport() -> RusticResult<HttpTransporter> {
    // Err means a provider is already installed; any installed one is ring,
    // since no other provider is linked. rustls 0.23.48 deprecates the ring
    // default provider (no post-quantum key exchange); see ADR 0010.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder().build().map_err(|err| {
        RusticError::with_source(ErrorKind::Backend, "Building the HTTP client failed.", err)
    })?;
    Ok(HttpTransporter::new(ReqwestTransport::new(client)))
}

fn backend_err(msg: &'static str, err: opendal::Error) -> Box<RusticError> {
    RusticError::with_source(ErrorKind::Backend, msg, err)
}

/// A rustic_core backend over a blocking opendal operator.
#[derive(Clone, Debug)]
pub struct OpendalBackend {
    operator: blocking::Operator,
}

impl OpendalBackend {
    /// Builds the operator for one destination.
    ///
    /// # Errors
    /// If the service configuration is invalid or the HTTP client fails.
    pub fn new(dest: &Destination) -> RusticResult<Self> {
        let op = match dest {
            Destination::Fs { root } => {
                let root = root.to_str().ok_or_else(|| {
                    RusticError::new(ErrorKind::InvalidInput, "fs root is not UTF-8")
                })?;
                opendal::Operator::new(services::Fs::default().root(root))
            }
            Destination::S3(s) => opendal::Operator::new(
                services::S3::default()
                    .endpoint(&s.endpoint)
                    .bucket(&s.bucket)
                    .region(&s.region)
                    .root(&s.root)
                    .access_key_id(&s.access_key_id)
                    .secret_access_key(&s.secret_access_key)
                    .disable_config_load(),
            ),
            Destination::Sftp(s) => opendal::Operator::new(
                services::Sftp::default()
                    .endpoint(&s.endpoint)
                    .user(&s.user)
                    .key(&s.key_path)
                    .root(&s.root)
                    .known_hosts_strategy("strict"),
            ),
            Destination::Webdav(s) => opendal::Operator::new(
                services::Webdav::default()
                    .endpoint(&s.endpoint)
                    .username(&s.username)
                    .password(&s.password)
                    .root(&s.root),
            ),
        }
        .map_err(|err| backend_err("Creating the opendal operator failed.", err))?;

        let ctx = OperationContext::new().with_http_transport(http_transport()?);
        let op = op
            .with_context(ctx)
            .layer(RetryLayer::new().with_max_times(RETRIES).with_jitter());

        let _guard = runtime().enter();
        let operator = blocking::Operator::new(op)
            .map_err(|err| backend_err("Creating the blocking operator failed.", err))?;
        Ok(Self { operator })
    }

    fn path(tpe: FileType, id: &Id) -> String {
        let hex = id.to_hex();
        match tpe {
            FileType::Config => "config".to_string(),
            FileType::Pack => format!("data/{}/{}", &hex[0..2], &hex[..]),
            _ => format!("{}/{}", tpe.dirname(), &hex[..]),
        }
    }
}

impl ReadBackend for OpendalBackend {
    fn location(&self) -> String {
        let info = self.operator.info();
        format!("opendal:{}:{}", info.scheme(), info.name())
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        if tpe == FileType::Config {
            return match self.operator.stat("config") {
                Ok(meta) => Ok(vec![(
                    Id::default(),
                    u32::try_from(meta.content_length()).unwrap_or_default(),
                )]),
                Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(Vec::new()),
                Err(err) => Err(backend_err("Reading the config metadata failed.", err)),
            };
        }
        let opts = ListOptions {
            recursive: true,
            ..Default::default()
        };
        let lister = self
            .operator
            .lister_options(&format!("{}/", tpe.dirname()), opts)
            .map_err(|err| backend_err("Listing failed.", err))?;
        let mut out = Vec::new();
        for entry in lister {
            let entry = entry.map_err(|err| backend_err("Listing failed.", err))?;
            let meta = entry.metadata();
            if !meta.is_file() {
                continue;
            }
            let Some(id) = Id::parse_some(entry.name(), tpe) else {
                continue;
            };
            let len = u32::try_from(meta.content_length()).map_err(|err| {
                RusticError::with_source(
                    ErrorKind::Backend,
                    "File too large for the repo format.",
                    err,
                )
            })?;
            out.push((id, len));
        }
        Ok(out)
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        Ok(self
            .operator
            .read(&Self::path(tpe, id))
            .map_err(|err| backend_err("Reading a file failed.", err))?
            .to_bytes())
    }

    fn read_partial(
        &self,
        tpe: FileType,
        id: &Id,
        _cacheable: bool,
        offset: u32,
        length: u32,
    ) -> RusticResult<Bytes> {
        let range = u64::from(offset)..u64::from(offset) + u64::from(length);
        let opts = ReadOptions {
            range: range.into(),
            ..Default::default()
        };
        Ok(self
            .operator
            .read_options(&Self::path(tpe, id), opts)
            .map_err(|err| backend_err("Partially reading a file failed.", err))?
            .to_bytes())
    }

    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        let info = self.operator.info();
        let root = info.root();
        let root = root.trim_matches('/');
        let rel = Self::path(tpe, id);
        if root.is_empty() {
            rel
        } else {
            format!("{root}/{rel}")
        }
    }
}

impl WriteBackend for OpendalBackend {
    fn create(&self) -> RusticResult<()> {
        for tpe in ALL_FILE_TYPES {
            self.operator
                .create_dir(&format!("{}/", tpe.dirname()))
                .map_err(|err| backend_err("Creating a repo directory failed.", err))?;
        }
        for i in 0u8..=255 {
            self.operator
                .create_dir(&format!("data/{i:02x}/"))
                .map_err(|err| backend_err("Creating a data directory failed.", err))?;
        }
        Ok(())
    }

    fn write_bytes(
        &self,
        tpe: FileType,
        id: &Id,
        _cacheable: bool,
        content: BytesList,
    ) -> RusticResult<()> {
        self.operator
            .write(&Self::path(tpe, id), content.into_vec())
            .map_err(|err| backend_err("Writing a file failed.", err))?;
        Ok(())
    }

    fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
        self.operator
            .delete(&Self::path(tpe, id))
            .map_err(|err| backend_err("Deleting a file failed.", err))
    }
}

/// A single already-open file backed up under a chosen snapshot path, so
/// that a spooled dump never goes through stdin.
#[derive(Debug)]
pub struct FileSource {
    file: File,
    path: PathBuf,
    meta: Metadata,
}

impl FileSource {
    /// # Errors
    /// If the file metadata cannot be read or the path has no file name.
    pub fn new(file: File, path: &Path) -> RusticResult<Self> {
        let m = file.metadata().map_err(|err| {
            RusticError::with_source(ErrorKind::InputOutput, "Reading file metadata failed.", err)
        })?;
        if path.file_name().is_none() {
            return Err(RusticError::new(
                ErrorKind::InvalidInput,
                "Snapshot path has no file name.",
            ));
        }
        let meta = Metadata {
            mode: Some(0o600),
            mtime: m
                .modified()
                .ok()
                .and_then(|t| jiff::Timestamp::try_from(t).ok()),
            size: m.len(),
            ..Default::default()
        };
        Ok(Self {
            file,
            path: path.to_path_buf(),
            meta,
        })
    }
}

impl ReadSource for FileSource {
    type Open = File;
    type Iter = Once<RusticResult<ReadSourceEntry<File>>>;

    fn size(&self) -> RusticResult<Option<u64>> {
        Ok(Some(self.meta.size))
    }

    fn entries(&self) -> Self::Iter {
        let name = self.path.file_name().unwrap_or(OsStr::new("file"));
        once(
            self.file
                .try_clone()
                .map(|f| ReadSourceEntry {
                    path: self.path.clone(),
                    node: Node::new_node(name, NodeType::File, self.meta.clone()),
                    open: Some(f),
                })
                .map_err(|err| {
                    RusticError::with_source(
                        ErrorKind::InputOutput,
                        "Duplicating the file handle failed.",
                        err,
                    )
                }),
        )
    }
}

fn restore_file(
    repo: &Repository<impl rustic_core::IndexedFull>,
    path: &Path,
    node: &Node,
) -> RusticResult<()> {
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

/// The path of `src` inside a restored snapshot root (absolute paths are
/// stored without the leading slash).
#[must_use]
pub fn snapshot_rel_path(src: &Path) -> PathBuf {
    src.strip_prefix("/").unwrap_or(src).to_path_buf()
}

/// The calls the worker needs, over one backend.
#[derive(Debug)]
pub struct Engine {
    backends: RepositoryBackends,
    opts: RepositoryOptions,
}

impl Engine {
    /// # Errors
    /// If the backend cannot be built.
    pub fn new(dest: &Destination, cache_dir: PathBuf) -> RusticResult<Self> {
        let be = Arc::new(OpendalBackend::new(dest)?);
        Ok(Self {
            backends: RepositoryBackends::new(be, None),
            opts: RepositoryOptions::default().cache_dir(cache_dir),
        })
    }

    /// An engine over any rustic_core backend (tests wrap ours).
    #[must_use]
    pub fn from_backend(be: Arc<dyn WriteBackend>, cache_dir: PathBuf) -> Self {
        Self {
            backends: RepositoryBackends::new(be, None),
            opts: RepositoryOptions::default().cache_dir(cache_dir),
        }
    }

    fn repo(&self) -> RusticResult<Repository<()>> {
        Repository::new_with_progress(&self.opts, &self.backends, NoProgressBars)
    }

    /// # Errors
    /// If a repo exists already or writing fails.
    pub fn init(&self, password: &str) -> RusticResult<Repo> {
        self.repo()?.init(
            &Credentials::password(password),
            &KeyOptions::default().hostname(Some("aio-ops".to_string())),
            &ConfigOptions::default(),
        )
    }

    /// # Errors
    /// If the password is wrong or the repo cannot be read.
    pub fn open(&self, password: &str) -> RusticResult<Repo> {
        self.repo()?.open(&Credentials::password(password))
    }

    fn snapshot(tag: &str) -> RusticResult<SnapshotFile> {
        let mut o = SnapshotOptions::default().add_tags(tag)?;
        o.host = Some("aio-ops".to_string());
        o.to_snapshot()
    }

    /// Backs up a directory or file tree. With `skip_if_unchanged`, a tree
    /// identical to the parent's is not saved (the returned snapshot then has
    /// the default id).
    ///
    /// # Errors
    /// If reading the source or writing the repo fails.
    pub fn backup_path(
        &self,
        repo: Repo,
        src: &Path,
        tag: &str,
        skip_if_unchanged: bool,
    ) -> RusticResult<SnapshotFile> {
        let src = src.to_str().ok_or_else(|| {
            RusticError::new(ErrorKind::InvalidInput, "Source path is not UTF-8.")
        })?;
        let paths = PathList::from_string(src)?.sanitize().map_err(|err| {
            RusticError::with_source(ErrorKind::InvalidInput, "Invalid source path.", err)
        })?;
        let mut opts = BackupOptions::default();
        opts.parent_opts.skip_if_unchanged = skip_if_unchanged;
        repo.to_indexed_ids()?
            .backup(&opts, &paths, Self::snapshot(tag)?)
    }

    /// Backs up one open file under `as_path`.
    ///
    /// # Errors
    /// If reading the file or writing the repo fails.
    pub fn backup_file(
        &self,
        repo: Repo,
        file: File,
        as_path: &Path,
        tag: &str,
    ) -> RusticResult<SnapshotFile> {
        let src = FileSource::new(file, as_path)?;
        repo.to_indexed_ids()?.archive(
            &BackupOptions::default(),
            &src,
            Self::snapshot(tag)?,
            &[as_path.to_path_buf()],
        )
    }

    /// Whether `backup_*` saved the snapshot.
    #[must_use]
    pub fn is_saved(&self, snap: &SnapshotFile) -> bool {
        snap.id != SnapshotId::default()
    }

    /// # Errors
    /// If listing or reading snapshots fails.
    pub fn snapshots(&self, repo: &Repo) -> RusticResult<Vec<SnapshotFile>> {
        repo.get_all_snapshots()
    }

    /// # Errors
    /// If writing a snapshot fails.
    pub fn save_snapshots(&self, repo: &Repo, snaps: Vec<SnapshotFile>) -> RusticResult<()> {
        repo.save_snapshots(snaps)
    }

    /// # Errors
    /// If deleting a snapshot file fails.
    pub fn delete_snapshots(&self, repo: &Repo, ids: &[SnapshotId]) -> RusticResult<()> {
        repo.delete_snapshots(ids)
    }

    /// Applies `keep` to all snapshots and deletes the rest; returns how many
    /// were removed.
    ///
    /// # Errors
    /// If the policy is empty or deleting fails.
    pub fn forget(
        &self,
        repo: &Repo,
        keep: &KeepOptions,
        now: &jiff::Zoned,
    ) -> RusticResult<usize> {
        let ids: Vec<_> = keep
            .apply(repo.get_all_snapshots()?, now)?
            .into_iter()
            .filter(|s| !s.keep)
            .map(|s| s.snapshot.id)
            .collect();
        repo.delete_snapshots(&ids)?;
        Ok(ids.len())
    }

    /// # Errors
    /// If the repo has structural errors or reading fails.
    pub fn check(&self, repo: &Repo) -> RusticResult<()> {
        repo.check(CheckOptions::default())?.is_ok()
    }

    /// The key the repo was opened with.
    #[must_use]
    pub fn current_key(&self, repo: &Repo) -> Option<KeyId> {
        *repo.key_id()
    }

    /// # Errors
    /// If listing keys fails.
    pub fn keys(&self, repo: &Repo) -> RusticResult<Vec<KeyId>> {
        Ok(repo.list::<KeyId>()?.collect())
    }

    /// # Errors
    /// If writing the key fails.
    pub fn add_key(&self, repo: &Repo, password: &str) -> RusticResult<KeyId> {
        repo.add_key(
            password,
            &KeyOptions::default().hostname(Some("aio-ops".to_string())),
        )
    }

    /// # Errors
    /// If `id` is the key in use or deleting fails.
    pub fn remove_key(&self, repo: &Repo, id: &KeyId) -> RusticResult<()> {
        repo.delete_key(id)
    }

    /// Restores the whole snapshot tree into `dest` with a bounded memory
    /// peak: `workers` threads each stream one file at a time through
    /// `Repository::dump` (blob by blob), instead of rustic_core's
    /// `restore`, whose 20 fixed reader threads each hold up to 40 MiB of
    /// coalesced pack data. Restores regular files and directories with
    /// mode and mtime; other node types and ownership are left to Task 2.
    ///
    /// # Errors
    /// If reading the repo or writing `dest` fails.
    pub fn restore_streaming(
        &self,
        repo: Repo,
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
        let (tx, rx) = std::sync::mpsc::sync_channel::<(PathBuf, Node)>(workers * 4);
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
                h.join().map_err(|_| {
                    RusticError::new(ErrorKind::Internal, "Restore worker panicked.")
                })??;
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

    /// Restores the whole snapshot tree into `dest` with rustic_core's own
    /// `restore` (fast, but see `restore_streaming` for its memory peak).
    ///
    /// # Errors
    /// If reading the repo or writing `dest` fails.
    pub fn restore_snapshot(
        &self,
        repo: Repo,
        snap: &SnapshotFile,
        dest: &Path,
    ) -> RusticResult<()> {
        let repo = repo.to_indexed()?;
        let node = repo.node_from_snapshot_and_path(snap, "")?;
        let ls = repo.ls(&node, &LsOptions::default())?;
        let dest = format!("{}/", dest.display());
        let dest = LocalDestination::new(&dest, true, !node.is_dir())?;
        let opts = RestoreOptions::default();
        let plan = repo.prepare_restore(&opts, ls.clone(), &dest, false)?;
        repo.restore(plan, &opts, ls, &dest)
    }
}
