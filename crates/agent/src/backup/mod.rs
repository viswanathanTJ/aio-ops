// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! Agent side of the `Backup` op group (spec M4 §6.2): source path rules
//! ([`paths`]), the job table ([`jobs`]), the per-job dirs ([`dirs`]) and the
//! sandboxed transient worker unit ([`unit_spec`], started through
//! [`units`]).
//!
//! The op body of `WorkerStart` holds the worker nonce: it is validated,
//! written once to the worker's stdin pipe and dropped here, never logged,
//! cloned into state or kept.

pub mod dirs;
pub mod jobs;
pub mod paths;
pub mod unit_spec;
pub mod units;

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, JobState, LocalRepo, Source, WorkerKind, WorkerStart,
    validate_repo_name,
};
use aio_ops_proto::{AgentError, Refusal};
use zeroize::Zeroizing;

use crate::ctx::{AgentCtx, AgentRoots};
use crate::handlers::Peer;
use crate::ratelimit::TokenBucket;
use dirs::check_job_id;
use jobs::{JobGuard, JobKind, JobTable, Outcome};
use unit_spec::{Resolved, unit_name, unit_spec};
use units::{SystemdUnits, UnitBackend, UnitError};

/// Length of the worker nonce (ruling R3).
const NONCE_LEN: usize = 32;
/// `WorkerStart`: 6 per minute.
const WORKER_START_BURST: u32 = 6;
const WORKER_START_REFILL: Duration = Duration::from_secs(10);
/// How often a running worker unit is polled.
const WATCH_INTERVAL: Duration = Duration::from_secs(2);

fn refused(reason: &str) -> AgentError {
    AgentError::Refused(Refusal {
        reason: reason.to_owned(),
        detail: String::new(),
    })
}

fn systemd_unavailable() -> AgentError {
    refused("systemd_unavailable")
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
    /// Where the worker's `ExecStart` binary comes from.
    exe: WorkerExe,
    /// CPUs a worker may use: the first four the agent may run on.
    cpus: Vec<u32>,
    units: Arc<dyn UnitBackend>,
}

/// The worker unit's `ExecStart` binary.
#[derive(Debug, Clone)]
enum WorkerExe {
    /// The agent's own path, resolved again at every `WorkerStart` (an
    /// upgrade renames a new binary over it; systemd needs a real path,
    /// never `/proc/self/exe`, which would name systemd itself).
    Current,
    /// A fixed path (tests); `None` refuses like a missing binary.
    Fixed(Option<PathBuf>),
}

impl WorkerExe {
    fn resolve(&self) -> Option<PathBuf> {
        match self {
            Self::Current => usable_exe(std::env::current_exe().ok()?),
            Self::Fixed(p) => p.clone(),
        }
    }
}

/// `p`, unless the kernel reports the binary as unlinked (`… (deleted)`),
/// which systemd could not start.
fn usable_exe(p: PathBuf) -> Option<PathBuf> {
    (!p.as_os_str().as_encoded_bytes().ends_with(b" (deleted)")).then_some(p)
}

/// The first [`unit_spec::MAX_CPUS`] CPUs this process may run on, from
/// `/proc/self/status` (`Cpus_allowed_list`), falling back to CPUs
/// `0..min(4, available_parallelism)`.
fn worker_cpus() -> Vec<u32> {
    let from_proc = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Cpus_allowed_list:").map(str::to_owned))
        })
        .map(|l| unit_spec::parse_cpu_list(&l))
        .unwrap_or_default();
    if !from_proc.is_empty() {
        return from_proc;
    }
    let n = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    (0..u32::try_from(n.min(unit_spec::MAX_CPUS)).unwrap_or(1)).collect()
}

impl State {
    /// State with the production directory bases and the system bus.
    pub fn new(roots: &AgentRoots) -> Self {
        Self::with_bases(roots, dirs::Bases::default())
    }

    /// State with the given directory bases and the system bus.
    pub fn with_bases(roots: &AgentRoots, bases: dirs::Bases) -> Self {
        let mut st = Self::with_parts(roots, bases, None, Arc::new(SystemdUnits::new()));
        st.exe = WorkerExe::Current;
        st
    }

    /// State with every part given: the bases, the worker binary and the
    /// unit backend.
    pub fn with_parts(
        _roots: &AgentRoots,
        bases: dirs::Bases,
        exe: Option<PathBuf>,
        units: Arc<dyn UnitBackend>,
    ) -> Self {
        Self {
            jobs: JobTable::new(),
            limits: JobLimits::default(),
            bases,
            exe: WorkerExe::Fixed(exe),
            cpus: worker_cpus(),
            units,
        }
    }

    /// The running and recently finished jobs.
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
        BackupOp::WorkerStart(start) => worker_start(ctx, start).await,
        BackupOp::JobStatus { job_id } => {
            check_job_id(&job_id)?;
            Ok(BackupResult::Job(job_status(st, job_id).await?))
        }
        BackupOp::JobCancel { job_id } => {
            check_job_id(&job_id)?;
            job_cancel(st, &job_id).await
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
            check_job_id(&job_id)?;
            if st.jobs.kind(&job_id).is_some() || st.jobs.outcome(&job_id).is_some() {
                return Err(dirs::self_copy_exists());
            }
            dirs::prepare_self_copy(&st.bases, &job_id)?;
            Ok(BackupResult::Done)
        }
    }
}

fn roots(roots: &AgentRoots) -> BackupResult {
    let strings = |v: &[PathBuf]| -> Vec<String> {
        v.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    };
    BackupResult::Roots {
        backup_roots: strings(&roots.backup_roots),
        local_repo_roots: strings(&roots.local_repo_roots),
        deny: paths::deny_list(),
    }
}

fn job_state(job_id: String, phase: JobPhase, o: Option<Outcome>) -> JobState {
    JobState {
        job_id,
        state: phase,
        exit_status: o.and_then(|o| o.exit_status),
        memory_peak_bytes: o.and_then(|o| o.memory_peak_bytes),
        stderr_tail: String::new(),
    }
}

/// A job's state: a kept outcome, else the unit's live state. A unit the
/// table does not know (left by an earlier agent process) is read by its
/// name: an ended one is recorded and released, a running one is watched.
/// `Unknown` means systemd has no such unit; any other bus error is an
/// error, never `Unknown`, so a caller cannot take a live worker for gone.
async fn job_status(st: &State, job_id: String) -> Result<JobState, AgentError> {
    if let Some(o) = st.jobs.outcome(&job_id) {
        return Ok(job_state(job_id, o.phase, Some(o)));
    }
    let name = unit_name(&job_id);
    Ok(match st.jobs.kind(&job_id) {
        Some(JobKind::Dump) => job_state(job_id, JobPhase::Running, None),
        Some(JobKind::Worker) => match st.units.status(&name).await {
            Ok(u) => {
                let o = units::snapshot(&u, st.jobs.cancel_requested(&job_id));
                job_state(job_id, o.phase, Some(o))
            }
            Err(_) => job_state(job_id, JobPhase::Running, None),
        },
        None => match st.units.status(&name).await {
            Ok(u) => {
                if let Some(o) = units::outcome(&u, false) {
                    st.jobs.record_finished(&job_id, JobKind::Worker, o);
                    units::release(st.units.as_ref(), &name, &u).await;
                    return Ok(job_state(job_id, o.phase, Some(o)));
                }
                if let Ok(guard) = st.jobs.try_start(&job_id, JobKind::Worker) {
                    spawn_watch(st, guard, name);
                }
                let o = units::snapshot(&u, false);
                job_state(job_id, o.phase, Some(o))
            }
            Err(UnitError::NotFound) => job_state(job_id, JobPhase::Unknown, None),
            Err(UnitError::Unavailable) => return Err(systemd_unavailable()),
            Err(e) => return Err(AgentError::Internal(format!("unit status: {e}"))),
        },
    })
}

async fn job_cancel(st: &State, job_id: &str) -> Result<BackupResult, AgentError> {
    match st.jobs.kind(job_id) {
        Some(JobKind::Dump) => return Err(refused("dump_unavailable")),
        Some(JobKind::Worker) => {
            st.jobs.request_cancel(job_id);
        }
        None if st.jobs.outcome(job_id).is_some() => return Ok(BackupResult::Done),
        None => {}
    }
    let name = unit_name(job_id);
    match st.units.stop(&name).await {
        Ok(()) => {
            if st.jobs.kind(job_id).is_none() {
                // A unit no watcher owns: record the stop ourselves.
                st.jobs.record_finished(
                    job_id,
                    JobKind::Worker,
                    Outcome {
                        phase: JobPhase::Cancelled,
                        exit_status: None,
                        memory_peak_bytes: None,
                    },
                );
            }
            Ok(BackupResult::Done)
        }
        Err(UnitError::NotFound) => Ok(BackupResult::Done),
        Err(UnitError::Unavailable) => Err(systemd_unavailable()),
        Err(e) => Err(AgentError::Internal(format!("stop unit: {e}"))),
    }
}

/// Watch the worker unit `name` until it ends, then keep its outcome and
/// release the unit. A unit that vanished was stopped (`Cancelled` when a
/// cancel was asked for, else `Failed`). Bus errors keep the slot and
/// retry, so a worker is never forgotten while it may still run.
fn spawn_watch(st: &State, guard: JobGuard, name: String) {
    let units = Arc::clone(&st.units);
    let jobs = st.jobs.clone();
    tokio::spawn(async move {
        let mut peak = None;
        loop {
            tokio::time::sleep(WATCH_INTERVAL).await;
            let cancel = jobs.cancel_requested(guard.job_id());
            match units.status(&name).await {
                Ok(u) => {
                    peak = u.memory_peak.or(peak);
                    if let Some(mut o) = units::outcome(&u, cancel) {
                        o.memory_peak_bytes = o.memory_peak_bytes.or(peak);
                        guard.finish(o);
                        units::release(units.as_ref(), &name, &u).await;
                        return;
                    }
                }
                Err(UnitError::NotFound) => {
                    let phase = if cancel {
                        JobPhase::Cancelled
                    } else {
                        JobPhase::Failed
                    };
                    guard.finish(Outcome {
                        phase,
                        exit_status: None,
                        memory_peak_bytes: peak,
                    });
                    return;
                }
                Err(_) => {}
            }
        }
    });
}

/// The checks that need no filesystem: ids, nonce length, repo names and
/// roots, and the kind/source combinations.
fn validate(ctx: &AgentCtx, start: &WorkerStart) -> Result<(), AgentError> {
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
    let mut self_data = false;
    for src in &start.sources {
        if let Source::SelfData { job_id } = src {
            check_job_id(job_id)?;
            // The copy is sealed for this job: one id, so a running job's
            // dir cannot be named by another.
            if *job_id != start.job_id {
                return Err(AgentError::BadRequest(
                    "a SelfData source must name the job itself".to_owned(),
                ));
            }
            self_data = true;
        }
    }
    if start.include_local_key && !self_data {
        return Err(AgentError::BadRequest(
            "include_local_key needs a SelfData source".to_owned(),
        ));
    }
    match start.kind {
        WorkerKind::Backup if start.sources.is_empty() => Err(AgentError::BadRequest(
            "a backup needs at least one source".to_owned(),
        )),
        WorkerKind::Probe if !start.sources.is_empty() => Err(AgentError::BadRequest(
            "a probe takes no sources".to_owned(),
        )),
        _ => Ok(()),
    }
}

fn resolve_sources(roots: &AgentRoots, sources: &[Source]) -> Result<Vec<PathBuf>, AgentError> {
    sources
        .iter()
        .filter_map(|s| match s {
            Source::Path(p) => Some(paths::resolve(roots, p)),
            Source::SelfData { .. } => None,
        })
        .collect()
}

/// The filesystem part of `WorkerStart`, run off the runtime: resolve the
/// sources, create the local repo dirs, expand the deny paths, then resolve
/// the sources again. A `SelfData` source seals the server's job dir and
/// checks its files ([`dirs::seal_self_copy`]); the unit binds only what
/// that returns.
///
/// `BindReadOnlyPaths=` follows symlinks when systemd mounts, so the unit
/// binds the canonical paths of this last resolution (made with
/// `openat2(RESOLVE_NO_SYMLINKS)`), and a source whose canonical path moved
/// since the first one is refused. A component swapped for a symlink after
/// this point and before systemd mounts the unit is still followed; that
/// window is the D-Bus round trip (milliseconds), and only someone who can
/// write inside a backup root can use it.
fn prepare(
    roots: &AgentRoots,
    bases: &dirs::Bases,
    start: &PrepareInput,
    cpus: Vec<u32>,
) -> Result<Resolved, AgentError> {
    let (sources, repos) = (&start.sources, &start.local_repos);
    let first = resolve_sources(roots, sources)?;
    let mut repo_dirs = Vec::with_capacity(repos.len());
    for r in repos {
        let root = roots
            .local_repo_roots
            .get(usize::from(r.root_id))
            .ok_or_else(|| paths::path_denied("unknown_root"))?;
        repo_dirs.push(dirs::prepare_repo_dir(bases, root, &r.name)?);
    }
    let deny_candidates = paths::deny_candidates(Path::new("/"));
    let sources_now = resolve_sources(roots, sources)?;
    if sources_now != first {
        return Err(paths::path_denied("changed"));
    }
    let self_binds = if sources.iter().any(|s| matches!(s, Source::SelfData { .. })) {
        dirs::seal_self_copy(bases, &start.job_id, start.include_local_key)?
    } else {
        Vec::new()
    };
    Ok(Resolved {
        sources: sources_now,
        repos: repo_dirs,
        deny_candidates,
        cpus,
        self_binds,
    })
}

/// The parts of a `WorkerStart` the filesystem step needs (no nonce).
#[derive(Debug, Clone)]
struct PrepareInput {
    job_id: String,
    sources: Vec<Source>,
    local_repos: Vec<LocalRepo>,
    include_local_key: bool,
}

/// A pipe holding `hex(nonce)` and a newline, write end closed; returns the
/// read end. The hex text lives only in a buffer zeroed on drop.
fn nonce_pipe(nonce: &[u8]) -> Result<OwnedFd, AgentError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut line = Zeroizing::new([0u8; 2 * NONCE_LEN + 1]);
    for (i, b) in nonce.iter().take(NONCE_LEN).enumerate() {
        line[2 * i] = HEX[usize::from(b >> 4)];
        line[2 * i + 1] = HEX[usize::from(b & 0x0f)];
    }
    line[2 * NONCE_LEN] = b'\n';
    let (r, mut w) = std::io::pipe().map_err(|e| AgentError::Internal(format!("pipe: {e}")))?;
    w.write_all(&line[..])
        .map_err(|e| AgentError::Internal(format!("pipe write: {e}")))?;
    drop(w);
    Ok(r.into())
}

/// Validate, take a job slot, then the rate-limit token (a `Busy` retry
/// costs none), prepare the filesystem, write the nonce to a pipe and start
/// the unit with the pipe as its stdin. Every failure after the slot is
/// taken drops the guard, which frees it. `start` (and its nonce) is
/// dropped before the unit is started.
async fn worker_start(ctx: &AgentCtx, start: WorkerStart) -> Result<BackupResult, AgentError> {
    let st = &ctx.backup;
    validate(ctx, &start)?;
    let exe = st.exe.resolve().ok_or_else(systemd_unavailable)?;
    let guard = st.jobs.try_start(&start.job_id, JobKind::Worker)?;
    if !st.limits.worker_start.try_take("Backup.WorkerStart") {
        return Err(refused("rate_limited"));
    }

    let (roots, bases, cpus) = (ctx.roots.clone(), st.bases.clone(), st.cpus.clone());
    let input = PrepareInput {
        job_id: start.job_id.clone(),
        sources: start.sources.clone(),
        local_repos: start.local_repos.clone(),
        include_local_key: start.include_local_key,
    };
    let resolved = tokio::task::spawn_blocking(move || prepare(&roots, &bases, &input, cpus))
        .await
        .map_err(|e| AgentError::Internal(format!("worker prepare: {e}")))??;
    if unit_spec::masks_cover_fixed_binds(&resolved) {
        return Err(paths::path_denied("overlaps_sandbox"));
    }
    let spec = unit_spec(&start, &resolved, &exe);
    let stdin = nonce_pipe(start.nonce.expose())?;
    let job_id = start.job_id.clone();
    drop(start);

    match st.units.start(&spec, stdin).await {
        Ok(()) => {
            spawn_watch(st, guard, spec.name);
            Ok(BackupResult::Started { job_id })
        }
        // Someone else's unit of that name: leave it alone.
        Err(UnitError::Exists) => Err(refused("job_exists")),
        Err(e) => {
            // The call may have failed after systemd created the unit (a
            // timeout or a dropped bus): stop it, best effort, so no worker
            // runs unwatched once the slot is freed.
            let _ = st.units.stop(&spec.name).await;
            Err(match e {
                UnitError::Unavailable => systemd_unavailable(),
                e => AgentError::Internal(format!("start unit: {e}")),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn nonce_pipe_holds_hex_and_newline_then_eof() {
        let n: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(29) ^ 0xa5).collect();
        let fd = nonce_pipe(&n).unwrap();
        let mut r = std::fs::File::from(fd);
        let mut got = String::new();
        r.read_to_string(&mut got).unwrap();
        let want: String = n.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, format!("{want}\n"));
    }

    #[test]
    fn a_deleted_binary_is_not_used() {
        let p = PathBuf::from("/usr/local/bin/aio-ops");
        assert_eq!(usable_exe(p.clone()), Some(p));
        assert_eq!(
            usable_exe(PathBuf::from("/usr/local/bin/aio-ops (deleted)")),
            None
        );
        assert!(WorkerExe::Current.resolve().is_some());
        assert_eq!(WorkerExe::Fixed(None).resolve(), None);
    }

    #[test]
    fn worker_cpus_are_at_most_four() {
        let c = worker_cpus();
        assert!(!c.is_empty() && c.len() <= unit_spec::MAX_CPUS);
    }
}
