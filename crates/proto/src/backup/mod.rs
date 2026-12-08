// Owned by M4 (contracts §h). Other lanes: do not edit.
//! `Backup` op group (spec M4 §6.2). Host paths travel as [`RootedPath`]; no
//! op carries a shell string, argv, URL or free path. The worker nonce is the
//! only secret that crosses the agent socket, once, in [`WorkerStart::nonce`].
//!
//! Wire shape: nested under the outer `"type":"Backup"` with an inner `"op"`
//! (or `"result"`) tag, so no struct here has a field named `type`, `op` or
//! `result`. Lane-owned request structs and struct variants refuse unknown
//! fields. Two exceptions, both carrying no extra data: the unit op
//! `BackupRoots` ignores extra keys (serde does not apply
//! `deny_unknown_fields` to unit variants of an internally tagged enum), and
//! so does the frozen shared `RootedPath` inside `Source::Path`.

use serde::{Deserialize, Serialize};

use crate::rooted::RootedPath;
use crate::secret::SecretBytes;

/// Lane revision, summed into `PROTOCOL_VERSION`.
pub const REV: u32 = 1;

/// Length of a ULID in its Crockford base32 text form.
const ULID_LEN: usize = 26;
/// Longest repository directory name.
const REPO_NAME_MAX: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum BackupOp {
    /// The configured backup and local repo roots and the deny list.
    BackupRoots,
    /// Start a worker job in a transient unit (job op: returns at once).
    WorkerStart(WorkerStart),
    /// State of a worker (or later dump/scratch) job.
    JobStatus { job_id: String },
    /// Stop a running job.
    JobCancel { job_id: String },
    /// Delete the job's agent-built staging and self-copy dirs.
    StagingRemove { job_id: String },
    /// Create the job's self-copy dir (owner `aio-ops`, 0700).
    SelfCopyPrepare { job_id: String },
}

impl BackupOp {
    /// Whether running the op twice has the same effect as running it once.
    #[must_use]
    pub fn is_idempotent(&self) -> bool {
        match self {
            Self::WorkerStart(_) => false,
            Self::BackupRoots
            | Self::JobStatus { .. }
            | Self::JobCancel { .. }
            | Self::StagingRemove { .. }
            | Self::SelfCopyPrepare { .. } => true,
        }
    }

    /// Stable op name for the agent journal, qualified with the group
    /// (for example `Backup.SomeOp`), so `Op::name` can return it unchanged.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::BackupRoots => "Backup.BackupRoots",
            Self::WorkerStart(_) => "Backup.WorkerStart",
            Self::JobStatus { .. } => "Backup.JobStatus",
            Self::JobCancel { .. } => "Backup.JobCancel",
            Self::StagingRemove { .. } => "Backup.StagingRemove",
            Self::SelfCopyPrepare { .. } => "Backup.SelfCopyPrepare",
        }
    }
}

/// Body of [`BackupOp::WorkerStart`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerStart {
    pub job_id: String,
    pub kind: WorkerKind,
    pub sources: Vec<Source>,
    /// Local destinations the worker may write. A list, not the spec's
    /// `Option`, because one run may write to several local repos.
    pub local_repos: Vec<LocalRepo>,
    /// Bind `/var/lib/aio-ops/local.key` for a `SelfData` source.
    pub include_local_key: bool,
    /// One-time 32-byte nonce the worker presents to the server (ruling R3).
    /// The agent passes it to the worker's stdin and never logs or keeps it.
    pub nonce: SecretBytes,
}

/// What the worker does. `Check`, `Prune` and `Restore` arrive in M4b/M4d.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerKind {
    Backup,
    /// Open or initialise the repository only (destination test).
    Probe,
}

/// A worker input. `Volume` and `Spool` arrive in M4b/M4c.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Source {
    /// A path beneath `[agent] backup_roots[root_id]`.
    Path(RootedPath),
    /// The server-made database copy in `self-copy/<job_id>/` plus the config.
    SelfData { job_id: String },
}

/// A local destination: `name` is a directory under
/// `[agent] local_repo_roots[root_id]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRepo {
    pub root_id: u16,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result")]
pub enum BackupResult {
    /// Absolute paths in config order (the index is the wire `root_id`), and
    /// the paths the agent always refuses inside them. `/var/lib/docker` is
    /// listed although `/var/lib/docker/volumes/*/_data` is allowed.
    Roots {
        backup_roots: Vec<String>,
        local_repo_roots: Vec<String>,
        deny: Vec<String>,
    },
    Started {
        job_id: String,
    },
    Job(JobState),
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobState {
    pub job_id: String,
    pub state: JobPhase,
    pub exit_status: Option<i32>,
    pub memory_peak_bytes: Option<u64>,
    /// Last bytes of the job's stderr; the server redacts it before display.
    pub stderr_tail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobPhase {
    Starting,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    /// The agent has no record of the job (never started, or forgotten).
    Unknown,
}

/// Whether `s` is a ULID in canonical text form: 26 upper-case Crockford
/// base32 characters, the first at most `7` so the value fits 128 bits.
#[must_use]
pub fn validate_job_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == ULID_LEN
        && b[0] <= b'7'
        && b.iter().all(|c| match c {
            b'0'..=b'9' => true,
            b'A'..=b'Z' => !matches!(c, b'I' | b'L' | b'O' | b'U'),
            _ => false,
        })
}

/// Whether `s` matches `^[a-z0-9][a-z0-9-]{0,62}$`.
#[must_use]
pub fn validate_repo_name(s: &str) -> bool {
    let b = s.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= REPO_NAME_MAX
        && alnum(&b[0])
        && b[1..].iter().all(|c| alnum(c) || *c == b'-')
}

#[cfg(test)]
mod tests;
