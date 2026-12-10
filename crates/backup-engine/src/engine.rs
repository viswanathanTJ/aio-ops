//! The engine interface the backup worker and `aio-ops recover` call. One
//! implementation: [`crate::RusticEngine`].

use std::path::{Path, PathBuf};

use aio_ops_proto::secret::SecretString;

use crate::{config::DestinationConfig, error::EngineError};

/// The tag that pins a snapshot: `forget` never removes it.
pub const KEEP_FOREVER_TAG: &str = "keep:forever";

/// One snapshot to take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRequest {
    /// Absolute source paths.
    pub sources: Vec<PathBuf>,
    /// Glob patterns (gitignore syntax) of entries to leave out.
    pub excludes: Vec<String>,
    /// Tags written into the snapshot.
    pub tags: Vec<String>,
    /// Snapshot host name (`aio-ops`).
    pub host: String,
    /// The parent (for unchanged detection and change scanning) is the
    /// newest snapshot with the same host and paths that carries all of
    /// these tags.
    pub parent_by_tags: Vec<String>,
}

/// What `snapshot` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotOutcome {
    /// A new snapshot was written.
    Saved(SnapshotInfo),
    /// The tree equals the parent's; nothing was written.
    Unchanged {
        /// The parent snapshot id (64 hex).
        parent: String,
    },
}

/// A snapshot as the server records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Full snapshot id (64 hex).
    pub restic_id: String,
    /// Unix seconds.
    pub time: i64,
    pub paths: Vec<String>,
    pub tags: Vec<String>,
    /// Bytes of all files read (0 when the snapshot has no summary, as
    /// some restic-written ones).
    pub bytes_total: u64,
    /// New data added to the repo, before compression.
    pub bytes_new: u64,
    /// Files processed.
    pub files: u64,
    /// Source entries that could not be read (the snapshot is still
    /// saved without them); 0 when the snapshot has no summary.
    pub error_count: u64,
}

/// Retention for one snapshot group. A zero count keeps none by that rule;
/// a policy with every rule zero or absent forgets nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeepPolicy {
    pub last: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
    pub within_days: Option<u32>,
}

/// Progress sink and cancel source for long operations. Called from the
/// async side only (never from rustic_core's threads), at most every
/// ~100 ms and before every repository write.
pub trait Progress: Send + Sync {
    fn report(&self, files_done: u64, bytes_done: u64);
    fn cancelled(&self) -> bool;
    /// An entry the restore did not recreate (device, fifo, socket), with
    /// the reason. Default: ignored.
    fn skipped(&self, _path: &str, _reason: &str) {}
}

/// An open repository. Opaque; operations on one handle run one at a time.
pub struct RepoHandle {
    pub(crate) inner: std::sync::Arc<crate::rustic::Inner>,
}

impl std::fmt::Debug for RepoHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoHandle").finish_non_exhaustive()
    }
}

/// The restic-format repository operations of one backup run.
#[async_trait::async_trait]
pub trait RepoEngine: Send + Sync {
    /// Opens the repo, or initialises it when the destination has no
    /// `config`. Removes locks older than 2 h; a younger lock is
    /// `EngineError::Locked`.
    async fn open_or_init(
        &self,
        cfg: &DestinationConfig,
        password: &SecretString,
        cache_dir: &Path,
    ) -> Result<RepoHandle, EngineError>;
    async fn snapshot(
        &self,
        repo: &RepoHandle,
        req: &SnapshotRequest,
        p: &dyn Progress,
    ) -> Result<SnapshotOutcome, EngineError>;
    /// Applies `keep` to the snapshots tagged `group_tag`, never touching
    /// pinned ones. Returns the removed ids. Any backend failure is `Err`
    /// (some snapshots may be gone already; re-running is safe).
    async fn forget(
        &self,
        repo: &RepoHandle,
        group_tag: &str,
        keep: &KeepPolicy,
    ) -> Result<Vec<String>, EngineError>;
    /// Snapshots, oldest first, optionally only those with `tag`.
    async fn snapshots(
        &self,
        repo: &RepoHandle,
        tag: Option<&str>,
    ) -> Result<Vec<SnapshotInfo>, EngineError>;
    /// Streams the snapshot into `target` file by file (ruling R-RESTORE).
    async fn restore(
        &self,
        repo: &RepoHandle,
        restic_id: &str,
        target: &Path,
        p: &dyn Progress,
    ) -> Result<(), EngineError>;
    /// Adds a key for `new` and switches the handle to it.
    async fn key_add(&self, repo: &RepoHandle, new: &SecretString) -> Result<(), EngineError>;
    /// Removes every key except the one the handle uses.
    async fn key_remove_others(&self, repo: &RepoHandle) -> Result<(), EngineError>;
    /// The repository id from `config` (64 hex).
    async fn repo_id(&self, repo: &RepoHandle) -> Result<String, EngineError>;
}
