// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! Agent side of the `Backup` op group (spec M4 §6.2): source path rules
//! ([`paths`]), the job table ([`jobs`]) and the per-job dirs ([`dirs`]).
//!
//! The op body of `WorkerStart` holds the worker nonce: it is validated and
//! dropped here, never logged, cloned into state or kept.

pub mod dirs;
pub mod jobs;
pub mod paths;

use std::time::Duration;

use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, JobState, Source, WorkerStart, validate_repo_name,
};
use aio_ops_proto::{AgentError, Refusal};

use crate::ctx::{AgentCtx, AgentRoots};
use crate::handlers::Peer;
use crate::ratelimit::TokenBucket;
use dirs::check_job_id;
use jobs::{JobKind, JobTable};

/// Length of the worker nonce (ruling R3).
const NONCE_LEN: usize = 32;
/// `WorkerStart`: 6 per minute.
const WORKER_START_BURST: u32 = 6;
const WORKER_START_REFILL: Duration = Duration::from_secs(10);

fn refused(reason: &str) -> AgentError {
    AgentError::Refused(Refusal {
        reason: reason.to_owned(),
        detail: String::new(),
    })
}

/// Per-op rate limits (named apart from the listener's `Limits`).
#[derive(Debug)]
pub struct JobLimits {
    worker_start: TokenBucket,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            worker_start: TokenBucket::new(WORKER_START_REFILL, WORKER_START_BURST),
        }
    }
}

/// Per-lane agent state, built once at startup.
#[derive(Debug)]
pub struct State {
    jobs: JobTable,
    limits: JobLimits,
    bases: dirs::Bases,
}

impl State {
    /// State with the production directory bases.
    pub fn new(roots: &AgentRoots) -> Self {
        Self::with_bases(roots, dirs::Bases::default())
    }

    /// State with the given directory bases.
    pub fn with_bases(_roots: &AgentRoots, bases: dirs::Bases) -> Self {
        Self {
            jobs: JobTable::new(),
            limits: JobLimits::default(),
            bases,
        }
    }

    /// The running jobs.
    #[must_use]
    pub fn jobs(&self) -> &JobTable {
        &self.jobs
    }
}

pub async fn handle(
    ctx: &AgentCtx,
    _peer: &Peer,
    op: BackupOp,
) -> Result<BackupResult, AgentError> {
    let st = &ctx.backup;
    match op {
        BackupOp::BackupRoots => Ok(roots(&ctx.roots)),
        BackupOp::WorkerStart(start) => worker_start(ctx, start),
        BackupOp::JobStatus { job_id } => {
            check_job_id(&job_id)?;
            let state = match st.jobs.kind(&job_id) {
                Some(_) => JobPhase::Running,
                None => JobPhase::Unknown,
            };
            Ok(BackupResult::Job(JobState {
                job_id,
                state,
                exit_status: None,
                memory_peak_bytes: None,
                stderr_tail: String::new(),
            }))
        }
        BackupOp::JobCancel { job_id } => {
            check_job_id(&job_id)?;
            match st.jobs.kind(&job_id) {
                None => Ok(BackupResult::Done),
                Some(JobKind::Worker) => Err(refused("systemd_unavailable")),
                Some(JobKind::Dump) => Err(refused("dump_unavailable")),
            }
        }
        BackupOp::StagingRemove { job_id } => {
            check_job_id(&job_id)?;
            if st.jobs.kind(&job_id).is_some() {
                return Err(refused("job_running"));
            }
            // A staging tree can be large: keep the walk off the runtime.
            let bases = st.bases.clone();
            tokio::task::spawn_blocking(move || dirs::remove_job_dirs(&bases, &job_id))
                .await
                .map_err(|e| AgentError::Internal(format!("staging remove: {e}")))??;
            Ok(BackupResult::Done)
        }
        BackupOp::SelfCopyPrepare { job_id } => {
            dirs::prepare_self_copy(&st.bases, &job_id)?;
            Ok(BackupResult::Done)
        }
    }
}

fn roots(roots: &AgentRoots) -> BackupResult {
    let strings = |v: &[std::path::PathBuf]| -> Vec<String> {
        v.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    };
    BackupResult::Roots {
        backup_roots: strings(&roots.backup_roots),
        local_repo_roots: strings(&roots.local_repo_roots),
        deny: paths::deny_list(),
    }
}

/// Validate every input, then refuse: the transient unit needs the systemd
/// connection, which the agent does not hold yet. `start` (and its nonce) is
/// dropped on return.
fn worker_start(ctx: &AgentCtx, start: WorkerStart) -> Result<BackupResult, AgentError> {
    if !ctx
        .backup
        .limits
        .worker_start
        .try_take("Backup.WorkerStart")
    {
        return Err(refused("rate_limited"));
    }
    check_job_id(&start.job_id)?;
    if start.nonce.expose().len() != NONCE_LEN {
        return Err(AgentError::BadRequest("nonce must be 32 bytes".to_owned()));
    }
    for repo in &start.local_repos {
        if !validate_repo_name(&repo.name) {
            return Err(AgentError::BadRequest("invalid repo name".to_owned()));
        }
        if ctx
            .roots
            .local_repo_roots
            .get(usize::from(repo.root_id))
            .is_none()
        {
            return Err(paths::path_denied("unknown_root"));
        }
    }
    for src in &start.sources {
        match src {
            Source::Path(p) => {
                paths::resolve(&ctx.roots, p)?;
            }
            Source::SelfData { job_id } => check_job_id(job_id)?,
        }
    }
    Err(refused("systemd_unavailable"))
}
