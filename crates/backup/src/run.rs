//! The run executor (spec §8.1–8.3): the 30 s tick, the queue, one run at a
//! time from `queued` to its final state, and startup recovery.
//!
//! A self run, in order: `SelfCopyPrepare` → `VACUUM INTO` the job's
//! self-copy dir → the audit head and group tags → the [`JobDriver`]
//! (offer the spec, register the nonce, `WorkerStart`, collect the worker's
//! results while polling `JobStatus`) → `StagingRemove` (always) → one
//! transaction for the destination results, the snapshot cache, the
//! forgotten snapshots, auth states and the run's final state → events.
//!
//! The executor writes no audit row: runs are observations (events), and a
//! caller that queues a run on someone's behalf audits that in its own
//! transaction ([`enqueue_in`]). No transaction is held across an agent,
//! secret-store or event call. Every exit finishes the run, so no run stays
//! `running` (which would block its plan through the not-queued-twice
//! rule); only a busy agent puts it back in the queue.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aio_ops_core::Clock;
use aio_ops_hub::Hub;
use aio_ops_observe_api::Severity;
use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{BackupOp, BackupResult, JobPhase, Source};
use aio_ops_proto::secret::SecretString;
use serde_json::{Value, json};
use sqlx::{SqliteConnection, SqlitePool};
use tracing::{debug, info, warn};

use crate::agent::{AgentFailure, AgentPort};
use crate::destinations::{self as dest, DestError, redact_error};
use crate::job::{JobDriver, JobEnd, JobError, JobLimits, JobReport, StartParams};
use crate::nonce::NonceRegistry;
use crate::repo::{destinations as dest_rows, plans, runs, snapshots};
use crate::schedule::{SELF_HOUR, SELF_MINUTE, next_daily_utc};
use crate::socket::{OfferError, WorkerEvent, WorkerJobs};
use crate::worker_proto::{DestOutcome, JobKind, JobSpec, SavedInfo};
use crate::{
    DestState, DestinationRow, PlanRow, RunFinish, RunRow, RunState, RunTrigger, SnapshotRow, ids,
    keep, selfdata,
};

/// The agent's `RuntimeMaxUSec` for a backup unit (agent `unit_spec`,
/// which this crate cannot depend on): the unit is stopped after it.
pub const BACKUP_RUNTIME_MAX: Duration = Duration::from_secs(6 * 3600);

/// The bounds of a backup run's worker job. The worker must connect well
/// inside the nonce's 60 s life; the whole job may take the unit's runtime
/// cap plus a margin for the copy and the last frames.
pub const RUN_LIMITS: JobLimits = JobLimits {
    connect: Duration::from_secs(45),
    overall: BACKUP_RUNTIME_MAX.saturating_add(Duration::from_secs(15 * 60)),
    poll: Duration::from_secs(2),
    grace: Duration::from_secs(10),
};

/// How often the background task ticks.
pub const TICK_EVERY: Duration = Duration::from_secs(30);

/// How long one agent call of the executor may take (the agent client has
/// its own, shorter, per-call timeout).
const AGENT_WAIT: Duration = Duration::from_secs(30);

/// Back-off after the agent answered `Busy`: 30 s, doubling, at most 10 min.
const BUSY_BACKOFF_FIRST: i64 = 30;
const BUSY_BACKOFF_MAX: i64 = 600;

/// The `error` of an event is at most 1 KB (spec §16.1).
const EVENT_ERROR_MAX: usize = 1024;

/// Stable run errors.
pub const ERR_NO_DESTINATION: &str = "no_destination";
pub const ERR_INTERRUPTED: &str = "interrupted";
pub const ERR_WORKER_UNAVAILABLE: &str = "worker_unavailable";
/// `skip_reason` values.
pub const SKIP_NO_CHANGES: &str = "no changes";
pub const SKIP_ALREADY_RUNNING: &str = "already running";

#[derive(Debug, Default)]
struct Backoff {
    /// Unix seconds before which no queued run is picked up.
    until: i64,
    streak: u32,
}

/// What the executor runs on. Built by the server's `BackupExt::new`; tests
/// build their own.
pub struct RunCtx {
    pub db: SqlitePool,
    pub agent: Arc<dyn AgentPort>,
    /// For `secrets()` and `events()`.
    pub hub: Arc<Hub>,
    pub nonces: Arc<NonceRegistry>,
    pub jobs: Arc<WorkerJobs>,
    pub clock: Arc<dyn Clock>,
    /// The server's data dir (`/var/lib/aio-ops`).
    pub data_dir: PathBuf,
    pub limits: JobLimits,
    worker_available: Arc<AtomicBool>,
    backoff: Mutex<Backoff>,
}

impl RunCtx {
    /// A context whose worker socket counts as served; see
    /// [`RunCtx::with_worker_flag`].
    #[must_use]
    pub fn new(
        db: SqlitePool,
        agent: Arc<dyn AgentPort>,
        hub: Arc<Hub>,
        nonces: Arc<NonceRegistry>,
        jobs: Arc<WorkerJobs>,
        clock: Arc<dyn Clock>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            db,
            agent,
            hub,
            nonces,
            jobs,
            clock,
            data_dir,
            limits: RUN_LIMITS,
            worker_available: Arc::new(AtomicBool::new(true)),
            backoff: Mutex::new(Backoff::default()),
        }
    }

    /// Shares the server's "worker socket is served" flag: while it is
    /// false, runs fail with `worker_unavailable` without calling the agent.
    #[must_use]
    pub fn with_worker_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.worker_available = flag;
        self
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    fn backoff(&self) -> std::sync::MutexGuard<'_, Backoff> {
        self.backoff.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one tick did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tick {
    /// No run was picked up (none queued, or backing off after `Busy`).
    Idle,
    /// This run was executed and ended in this state.
    Ran(String, RunState),
    /// The agent was busy: the run is queued again and pick-up backs off.
    Busy,
}

// --------------------------------------------------------------- queue --

/// Queues a run of `plan_id`, or, when the plan already has one queued or
/// running, records a `skipped` run with reason `already running`.
pub async fn enqueue(
    db: &SqlitePool,
    plan_id: &str,
    trigger: RunTrigger,
    requested_by: Option<&str>,
    now: i64,
) -> crate::Result<RunRow> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let row = enqueue_in(&mut tx, plan_id, trigger, requested_by, now).await?;
    tx.commit().await?;
    Ok(row)
}

/// [`enqueue`] on the caller's `BEGIN IMMEDIATE` transaction (which may
/// also carry the caller's audit row).
pub async fn enqueue_in(
    db: &mut SqliteConnection,
    plan_id: &str,
    trigger: RunTrigger,
    requested_by: Option<&str>,
    now: i64,
) -> crate::Result<RunRow> {
    if runs::active_for_plan(db, plan_id).await? {
        runs::insert_skipped(
            db,
            plan_id,
            trigger,
            requested_by,
            SKIP_ALREADY_RUNNING,
            now,
        )
        .await
    } else {
        runs::insert_queued(db, plan_id, trigger, requested_by, now).await
    }
}

/// The self plan's schedule: on first start `next_run_at` is set to the
/// next 02:15 UTC; when it is due a `schedule` run is queued and
/// `next_run_at` moves to the first 02:15 after now, so an overdue plan
/// runs once after downtime.
async fn schedule_self(ctx: &RunCtx) -> crate::Result<()> {
    let now = ctx.clock.now();
    let now_s = now.unix_timestamp();
    let mut tx = ctx.db.begin_with("BEGIN IMMEDIATE").await?;
    let Some(plan) = plans::self_plan(&mut tx).await? else {
        return Ok(());
    };
    if !plan.enabled {
        return Ok(());
    }
    let next = next_daily_utc(now, SELF_HOUR, SELF_MINUTE).unix_timestamp();
    match plan.next_run_at {
        None => {}
        Some(due) if due <= now_s => {
            let run = enqueue_in(&mut tx, &plan.id, RunTrigger::Schedule, None, now_s).await?;
            debug!(run_id = run.id, state = run.state.as_str(), "self plan due");
        }
        Some(_) => return Ok(()),
    }
    plans::set_next_run_at(&mut tx, &plan.id, Some(next)).await?;
    tx.commit().await?;
    Ok(())
}

/// One tick: the self plan's due check, then the oldest queued run
/// (requested before scheduled), executed to its end. One at a time: the
/// caller ticks again only after this returns.
pub async fn tick(ctx: &RunCtx) -> Tick {
    if let Err(e) = schedule_self(ctx).await {
        warn!(error = %e, "backup schedule check failed");
    }
    let now = ctx.now();
    if now < ctx.backoff().until {
        return Tick::Idle;
    }
    let claimed = async {
        let mut c = ctx.db.acquire().await?;
        runs::claim_next_queued(&mut c, now).await
    }
    .await;
    let run = match claimed {
        Ok(Some(run)) => run,
        Ok(None) => return Tick::Idle,
        Err(e) => {
            warn!(error = %e, "cannot pick up a queued backup run");
            return Tick::Idle;
        }
    };
    let state = execute(ctx, &run.id).await;
    let mut b = ctx.backoff();
    if state == RunState::Queued {
        let delay = BUSY_BACKOFF_FIRST
            .saturating_mul(1 << b.streak.min(5))
            .min(BUSY_BACKOFF_MAX);
        b.streak = b.streak.saturating_add(1);
        b.until = ctx.now() + delay;
        info!(
            run_id = run.id,
            delay, "backup worker busy; run stays queued"
        );
        Tick::Busy
    } else {
        *b = Backoff::default();
        Tick::Ran(run.id, state)
    }
}

// ------------------------------------------------------------ recovery --

async fn agent_call(ctx: &RunCtx, op: BackupOp) -> Result<BackupResult, AgentFailure> {
    match tokio::time::timeout(AGENT_WAIT, ctx.agent.call(op)).await {
        Ok(r) => r,
        Err(_) => Err(AgentFailure::Unavailable(
            "the agent call timed out".to_owned(),
        )),
    }
}

/// Best effort: deletes the job's self-copy dir.
async fn staging_remove(ctx: &RunCtx, job_id: &str) {
    let op = BackupOp::StagingRemove {
        job_id: job_id.to_owned(),
    };
    if let Err(e) = agent_call(ctx, op).await {
        warn!(job_id, error = %e, "StagingRemove failed; the self copy may remain");
    }
}

/// Startup: every run still `running` was cut off by the restart (its
/// spec and socket link lived in the old process), so each becomes
/// `failed` with error `interrupted`. For a run with an agent job,
/// `JobStatus` is asked first (it also releases the agent's job slot), a
/// unit still starting or running is cancelled, and the job's self-copy
/// dir is removed. An unreachable agent does not stop the recovery.
/// Returns the number of runs recovered.
pub async fn recover(ctx: &RunCtx) -> usize {
    let interrupted = async {
        let mut c = ctx.db.acquire().await?;
        runs::interrupted(&mut c).await
    }
    .await;
    let interrupted = match interrupted {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "cannot list interrupted backup runs");
            return 0;
        }
    };
    let mut n = 0;
    for run in interrupted {
        if let Some(job) = &run.agent_job_id {
            let status = agent_call(
                ctx,
                BackupOp::JobStatus {
                    job_id: job.clone(),
                },
            )
            .await;
            match status {
                Ok(BackupResult::Job(s))
                    if matches!(s.state, JobPhase::Starting | JobPhase::Running) =>
                {
                    let op = BackupOp::JobCancel {
                        job_id: job.clone(),
                    };
                    if let Err(e) = agent_call(ctx, op).await {
                        warn!(job_id = job, error = %e, "cannot cancel an interrupted backup job");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    debug!(job_id = job, error = %e, "JobStatus of an interrupted job failed")
                }
            }
            staging_remove(ctx, job).await;
        }
        let plan = load_plan(ctx, &run.plan_id).await;
        match fail_all(ctx, &run, plan.as_ref(), &[], ERR_INTERRUPTED).await {
            Ok(_) => n += 1,
            Err(e) => warn!(run_id = run.id, error = %e, "cannot finish an interrupted run"),
        }
    }
    n
}

// ------------------------------------------------------------- execute --

#[derive(Debug, thiserror::Error)]
enum RunError {
    #[error(transparent)]
    Db(#[from] crate::Error),
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
}

/// Why the job part of a run stopped before it had results.
enum Abort {
    /// The agent's worker slot is taken: queue the run again.
    Busy,
    /// The run fails with this (redacted) error.
    Fail(String),
}

/// What went into the worker job.
struct Prepared {
    spec_dests: Vec<String>,
    /// Destinations that could not be loaded (a secret missing, ...).
    load_failures: BTreeMap<String, String>,
    known: Vec<SecretString>,
    tags: Vec<String>,
    sources: Vec<PathBuf>,
    /// Milliseconds per destination, from the worker's frames.
    durations: HashMap<String, i64>,
}

/// Executes a queued or claimed (`running`) run to its final state and
/// returns it. `Queued` means the agent was busy and the run is queued
/// again. A run in any other state is left alone and its state returned.
pub async fn execute(ctx: &RunCtx, run_id: &str) -> RunState {
    match execute_inner(ctx, run_id).await {
        Ok(state) => state,
        Err(e) => {
            warn!(run_id, error = %e, "backup run failed");
            let run = async {
                let mut c = ctx.db.acquire().await?;
                runs::get(&mut c, run_id).await
            }
            .await;
            let Ok(Some(run)) = run else {
                return RunState::Failed;
            };
            let plan = load_plan(ctx, &run.plan_id).await;
            let msg = redact_error(&e.to_string(), &[]);
            fail_all(ctx, &run, plan.as_ref(), &[], &msg)
                .await
                .unwrap_or(RunState::Failed)
        }
    }
}

async fn load_plan(ctx: &RunCtx, plan_id: &str) -> Option<PlanRow> {
    let mut c = ctx.db.acquire().await.ok()?;
    plans::get(&mut c, plan_id).await.ok().flatten()
}

async fn execute_inner(ctx: &RunCtx, run_id: &str) -> Result<RunState, RunError> {
    let mut c = ctx.db.acquire().await?;
    let Some(run) = runs::get(&mut c, run_id).await? else {
        warn!(run_id, "no such backup run");
        return Ok(RunState::Failed);
    };
    match run.state {
        RunState::Queued => {
            runs::mark_running(&mut c, run_id, ctx.now()).await?;
        }
        RunState::Running => {}
        other => return Ok(other),
    }
    let plan = plans::get(&mut c, &run.plan_id).await?;
    let dests = plans::destinations_of(&mut c, &run.plan_id).await?;
    drop(c);

    let Some(plan) = plan else {
        return fail_all(ctx, &run, None, &dests, "the plan no longer exists").await;
    };
    if plan.kind != "self" {
        // User plans arrive in M4b.
        return fail_all(ctx, &run, Some(&plan), &dests, "unsupported plan kind").await;
    }
    // Before any agent call.
    if dests.is_empty() {
        return fail_all(ctx, &run, Some(&plan), &dests, ERR_NO_DESTINATION).await;
    }
    if !ctx.worker_available.load(Ordering::Acquire) {
        return fail_all(ctx, &run, Some(&plan), &dests, ERR_WORKER_UNAVAILABLE).await;
    }

    // One job id for the agent job, the self copy, `SelfData` and the spec,
    // recorded first so a restart can clean up after it.
    let job_id = ids::new_id();
    {
        let mut c = ctx.db.acquire().await?;
        runs::set_running(&mut c, run_id, &job_id).await?;
    }
    let outcome = self_job(ctx, &run, &plan, &dests, &job_id).await;
    staging_remove(ctx, &job_id).await;
    match outcome {
        Err(Abort::Busy) => {
            let mut c = ctx.db.acquire().await?;
            runs::requeue(&mut c, run_id).await?;
            Ok(RunState::Queued)
        }
        Err(Abort::Fail(msg)) => fail_all(ctx, &run, Some(&plan), &dests, &msg).await,
        Ok((prep, report)) => record(ctx, &run, &plan, &dests, prep, &report).await,
    }
}

/// The self run's job: copy, tags, spec, worker. Everything returned in
/// `Abort::Fail` is already redacted.
async fn self_job(
    ctx: &RunCtx,
    run: &RunRow,
    plan: &PlanRow,
    dests: &[DestinationRow],
    job_id: &str,
) -> Result<(Prepared, JobReport), Abort> {
    let fail = |m: String| Abort::Fail(redact_error(&m, &[]));
    // 1. The self-copy dir, then the copy.
    let op = BackupOp::SelfCopyPrepare {
        job_id: job_id.to_owned(),
    };
    agent_call(ctx, op)
        .await
        .map_err(|e| fail(format!("cannot prepare the self copy: {}", agent_text(&e))))?;
    let copy = selfdata::copy_path(&ctx.data_dir, job_id).map_err(|e| fail(e.to_string()))?;
    selfdata::vacuum_into(&ctx.db, &copy)
        .await
        .map_err(|e| fail(format!("cannot copy the database: {e}")))?;

    // 2. The tags: the group, the run, the audit head.
    let (head, include_key) = async {
        let mut c = ctx.db.acquire().await?;
        let head = selfdata::audit_head(&mut c).await?;
        let key = selfdata::include_local_key(&mut c).await?;
        Ok::<_, crate::Error>((head, key))
    }
    .await
    .map_err(|e| fail(e.to_string()))?;
    let mut tags = vec![
        format!("plan:{}", plan.id),
        format!("run:{}", run.id),
        "aio-ops".to_owned(),
    ];
    tags.extend(selfdata::audit_tags(head.as_ref()));

    // 3. The secrets and the destinations, local first (plan order).
    let store = ctx.hub.secrets();
    let password = dest::load_password(&*store).await.map_err(|e| match e {
        DestError::Sealed => Abort::Fail("vault_sealed".to_owned()),
        e => fail(format!("cannot load the repository key: {e}")),
    })?;
    let roots = if dests.iter().any(|d| d.provider == crate::Provider::Local) {
        dest::local_roots(&*ctx.agent)
            .await
            .map_err(|e| fail(format!("cannot read the local repo roots: {e}")))?
    } else {
        Vec::new()
    };
    let mut start = StartParams {
        sources: vec![Source::SelfData {
            job_id: job_id.to_owned(),
        }],
        local_repos: Vec::new(),
        include_local_key: include_key,
    };
    let mut known = vec![password.clone()];
    let mut spec_dests = Vec::new();
    let mut destinations = Vec::new();
    let mut load_failures = BTreeMap::new();
    for d in dests {
        match dest::load_destination(&*store, d, &roots).await {
            Ok(l) => {
                start.local_repos.extend(l.local_repo);
                known.extend(l.secrets);
                spec_dests.push(d.id.clone());
                destinations.push(l.job);
            }
            Err(e) => {
                load_failures.insert(d.id.clone(), format!("cannot load the destination: {e}"));
            }
        }
    }
    if destinations.is_empty() {
        let msg = load_failures.values().next().cloned().unwrap_or_default();
        return Err(Abort::Fail(redact_known(&msg, &known)));
    }
    let sources =
        selfdata::sources(&ctx.data_dir, job_id, include_key).map_err(|e| fail(e.to_string()))?;

    // 4. The job. The deny list stays empty: the agent's holds
    //    /var/lib/aio-ops and /etc/aio-ops, which a self run backs up; the
    //    worker's namespace holds only the bound files anyway.
    let spec = JobSpec {
        job_id: job_id.to_owned(),
        kind: JobKind::Backup,
        password,
        destinations,
        sources: sources.clone(),
        excludes: Vec::new(),
        deny: Vec::new(),
        tags: tags.clone(),
        keep: keep::job_keep(plan),
    };
    let driver = JobDriver {
        agent: &*ctx.agent,
        jobs: &ctx.jobs,
        nonces: &ctx.nonces,
    };
    let mut durations = HashMap::new();
    let mut mark = Instant::now();
    let on_event = |ev: &WorkerEvent| match ev {
        WorkerEvent::Connected => mark = Instant::now(),
        WorkerEvent::DestResult { dest_id, .. } => {
            let ms = i64::try_from(mark.elapsed().as_millis()).unwrap_or(i64::MAX);
            durations.insert(dest_id.clone(), ms);
            mark = Instant::now();
        }
        WorkerEvent::Progress { .. } | WorkerEvent::Done => {}
    };
    let report = match driver.run(spec, start, ctx.limits, None, on_event).await {
        Ok(r) => r,
        Err(JobError::Busy) => return Err(Abort::Busy),
        Err(JobError::Refused(r)) => {
            return Err(Abort::Fail(format!("the agent refused: {}", r.reason)));
        }
        Err(JobError::Agent(e)) => {
            return Err(fail(format!("cannot start the worker: {}", agent_text(&e))));
        }
        Err(JobError::Offer(OfferError::Invalid(m))) => {
            return Err(Abort::Fail(redact_known(&m, &known)));
        }
        Err(JobError::Offer(OfferError::Duplicate)) => {
            return Err(fail("duplicate job id".to_owned()));
        }
        Err(JobError::Nonce(e)) => return Err(fail(format!("cannot make a nonce: {e}"))),
    };
    Ok((
        Prepared {
            spec_dests,
            load_failures,
            known,
            tags,
            sources,
            durations,
        },
        report,
    ))
}

fn agent_text(e: &AgentFailure) -> String {
    match e {
        AgentFailure::Agent(AgentError::Busy) => "busy".to_owned(),
        AgentFailure::Agent(AgentError::Refused(r)) => format!("refused ({})", r.reason),
        AgentFailure::Agent(e) => e.to_string(),
        AgentFailure::Unavailable(_) => "agent_unavailable".to_owned(),
    }
}

fn redact_known(s: &str, known: &[SecretString]) -> String {
    let refs: Vec<&SecretString> = known.iter().collect();
    redact_error(s, &refs)
}

fn cap(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Why a job ended without `Done`, for destinations that got no result.
fn end_message(report: &JobReport, known: &[SecretString]) -> String {
    let tail = report
        .status
        .as_ref()
        .map(|s| s.stderr_tail.trim())
        .filter(|t| !t.is_empty());
    let msg = match report.end {
        JobEnd::NeverConnected => "The backup worker did not start.".to_owned(),
        JobEnd::TimedOut => "The backup run hit its time limit and was stopped.".to_owned(),
        JobEnd::Cancelled => "The backup run was cancelled.".to_owned(),
        JobEnd::Done | JobEnd::WorkerExited(_) => match tail {
            Some(t) => format!("The backup worker ended without a result: {t}"),
            None => "The backup worker ended without a result.".to_owned(),
        },
    };
    redact_known(&msg, known)
}

/// One destination's recorded result.
struct DestResult {
    id: String,
    label: String,
    state: DestState,
    error: Option<String>,
    snapshot: Option<SavedInfo>,
    forgotten: Vec<String>,
    /// The redacted worker error of an auth failure.
    auth_expired: Option<String>,
    ok: bool,
}

fn saved_info(o: &DestOutcome) -> Option<SavedInfo> {
    match o {
        DestOutcome::Saved {
            restic_id,
            bytes_new,
            bytes_total,
            files,
            error_count,
            time,
            ..
        } => Some(SavedInfo {
            restic_id: restic_id.clone(),
            bytes_new: *bytes_new,
            bytes_total: *bytes_total,
            files: *files,
            error_count: *error_count,
            time: *time,
        }),
        DestOutcome::Failed { saved, .. } => saved.clone(),
        DestOutcome::Unchanged => None,
    }
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Writes the results of a job that ran, then emits the events.
async fn record(
    ctx: &RunCtx,
    run: &RunRow,
    plan: &PlanRow,
    dests: &[DestinationRow],
    prep: Prepared,
    report: &JobReport,
) -> Result<RunState, RunError> {
    let now = ctx.now();
    let end_msg = end_message(report, &prep.known);
    let results: Vec<DestResult> = dests
        .iter()
        .map(|d| {
            let base = |state, error: Option<String>, ok| DestResult {
                id: d.id.clone(),
                label: d.label.clone(),
                state,
                error,
                snapshot: None,
                forgotten: Vec::new(),
                auth_expired: None,
                ok,
            };
            if let Some(e) = prep.load_failures.get(&d.id) {
                return base(DestState::Failed, Some(redact_known(e, &prep.known)), false);
            }
            if !prep.spec_dests.contains(&d.id) {
                return base(DestState::Failed, Some(end_msg.clone()), false);
            }
            match report.outcome(&d.id) {
                Some(o @ DestOutcome::Saved { forgotten, .. }) => DestResult {
                    snapshot: saved_info(o),
                    forgotten: forgotten.clone(),
                    ..base(DestState::Ok, None, true)
                },
                Some(DestOutcome::Unchanged) => base(DestState::Skipped, None, true),
                Some(
                    o @ DestOutcome::Failed {
                        auth_expired,
                        error,
                        ..
                    },
                ) => {
                    let redacted = redact_known(error, &prep.known);
                    let shown = if *auth_expired {
                        format!("{} needs you to sign in again.", d.label)
                    } else {
                        redacted.clone()
                    };
                    DestResult {
                        snapshot: saved_info(o),
                        auth_expired: auth_expired.then_some(redacted),
                        ..base(DestState::Failed, Some(shown), false)
                    }
                }
                None => base(DestState::Failed, Some(end_msg.clone()), false),
            }
        })
        .collect();

    let ok = results.iter().filter(|r| r.ok).count();
    let failed = results.len() - ok;
    let any_saved = results.iter().any(|r| r.ok && r.state == DestState::Ok);
    let (state, skip_reason) = if report.end != JobEnd::Done || ok == 0 {
        (RunState::Failed, None)
    } else if failed > 0 {
        (RunState::Partial, None)
    } else if any_saved {
        (RunState::Succeeded, None)
    } else {
        (RunState::Skipped, Some(SKIP_NO_CHANGES.to_owned()))
    };
    let error = match state {
        RunState::Failed | RunState::Partial => {
            let mut s = String::new();
            for r in results.iter().filter(|r| !r.ok) {
                if !s.is_empty() {
                    s.push_str("; ");
                }
                let _ = write!(s, "{}: {}", r.label, r.error.as_deref().unwrap_or(""));
            }
            if s.is_empty() {
                s = end_msg.clone();
            }
            Some(redact_known(&s, &prep.known))
        }
        _ => None,
    };
    let saved: Vec<&SavedInfo> = results.iter().filter_map(|r| r.snapshot.as_ref()).collect();
    let max = |f: fn(&SavedInfo) -> u64| saved.iter().map(|s| to_i64(f(s))).max();
    let finish = RunFinish {
        state,
        ended_at: now,
        bytes_new: max(|s| s.bytes_new),
        bytes_total: max(|s| s.bytes_total),
        files: max(|s| s.files),
        error,
        skip_reason,
    };

    let paths = serde_json::to_string(
        &prep
            .sources
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_owned());
    let tags = serde_json::to_string(&prep.tags).unwrap_or_else(|_| "[]".to_owned());

    let mut expired = Vec::new();
    let mut tx = ctx.db.begin_with("BEGIN IMMEDIATE").await?;
    for r in &results {
        runs::set_destination_result(
            &mut tx,
            &run.id,
            &r.id,
            r.state,
            r.snapshot.as_ref().map(|s| s.restic_id.as_str()),
            r.snapshot.as_ref().map(|s| to_i64(s.bytes_new)),
            prep.durations.get(&r.id).copied(),
            r.error.as_deref(),
        )
        .await?;
        if let Some(s) = &r.snapshot {
            snapshots::upsert_many(
                &mut tx,
                &[SnapshotRow {
                    id: ids::new_id(),
                    destination_id: r.id.clone(),
                    restic_id: s.restic_id.clone(),
                    plan_id: Some(plan.id.clone()),
                    run_id: Some(run.id.clone()),
                    time: s.time,
                    paths: paths.clone(),
                    tags: tags.clone(),
                    bytes_total: Some(to_i64(s.bytes_total)),
                    bytes_new: Some(to_i64(s.bytes_new)),
                    files: Some(to_i64(s.files)),
                    error_count: to_i64(s.error_count),
                    pinned: false,
                    keep_until: None,
                    forgotten_at: None,
                }],
            )
            .await?;
        }
        // `forgotten` is only ever read from a `Saved` outcome.
        if r.state == DestState::Ok && !r.forgotten.is_empty() {
            snapshots::mark_forgotten(&mut tx, &r.id, &r.forgotten, now).await?;
        }
        if let Some(e) = &r.auth_expired {
            if dest_rows::mark_auth_expired(&mut tx, &r.id, e).await? {
                expired.push(r);
            }
        } else if r.ok {
            dest_rows::mark_auth_ok(&mut tx, &r.id).await?;
        }
    }
    runs::settle_pending(&mut tx, &run.id, DestState::Skipped, None).await?;
    runs::finish(&mut tx, &run.id, &finish).await?;
    tx.commit().await?;

    let events = ctx.hub.events();
    for r in expired {
        let data = json!({
            "plan": plan.name,
            "destinations": [{"id": r.id, "label": r.label}],
            "error": r.auth_expired.as_deref().map(|e| cap(e, EVENT_ERROR_MAX)),
            "run_id": run.id,
        });
        events
            .emit(
                "backup.destination_auth_expired",
                &plan.name,
                Severity::Warning,
                data,
            )
            .await;
    }
    let kind = match state {
        RunState::Failed => Some(("backup.failed", Severity::Critical)),
        RunState::Partial => Some(("backup.partial", Severity::Warning)),
        _ => None,
    };
    if let Some((kind, severity)) = kind {
        let list: Vec<Value> = results
            .iter()
            .map(|r| json!({"id": r.id, "label": r.label, "state": r.state.as_str()}))
            .collect();
        let data = json!({
            "plan": plan.name,
            "destinations": list,
            "error": finish.error.as_deref().map(|e| cap(e, EVENT_ERROR_MAX)),
            "run_id": run.id,
        });
        events.emit(kind, &plan.name, severity, data).await;
    }
    info!(
        run_id = run.id,
        state = state.as_str(),
        ok,
        failed,
        "backup run finished"
    );
    Ok(state)
}

/// Finishes a run as `failed` with `error` (already safe to store) for
/// every destination, and emits `backup.failed`.
async fn fail_all(
    ctx: &RunCtx,
    run: &RunRow,
    plan: Option<&PlanRow>,
    dests: &[DestinationRow],
    error: &str,
) -> Result<RunState, RunError> {
    let error = cap(error, dest::ERROR_MAX);
    let now = ctx.now();
    let mut tx = ctx.db.begin_with("BEGIN IMMEDIATE").await?;
    for d in dests {
        runs::set_destination_result(
            &mut tx,
            &run.id,
            &d.id,
            DestState::Failed,
            None,
            None,
            None,
            Some(&error),
        )
        .await?;
    }
    runs::settle_pending(&mut tx, &run.id, DestState::Failed, Some(&error)).await?;
    runs::finish(
        &mut tx,
        &run.id,
        &RunFinish {
            state: RunState::Failed,
            ended_at: now,
            bytes_new: None,
            bytes_total: None,
            files: None,
            error: Some(error.clone()),
            skip_reason: None,
        },
    )
    .await?;
    tx.commit().await?;

    let name = plan.map_or_else(|| run.plan_id.clone(), |p| p.name.clone());
    let list: Vec<Value> = dests
        .iter()
        .map(|d| json!({"id": d.id, "label": d.label, "state": DestState::Failed.as_str()}))
        .collect();
    let data = json!({
        "plan": name,
        "destinations": list,
        "error": cap(&error, EVENT_ERROR_MAX),
        "run_id": run.id,
    });
    ctx.hub
        .events()
        .emit("backup.failed", &name, Severity::Critical, data)
        .await;
    info!(run_id = run.id, error, "backup run failed");
    Ok(RunState::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_limits_cover_the_unit_cap() {
        assert!(RUN_LIMITS.overall > BACKUP_RUNTIME_MAX);
        assert!(
            RUN_LIMITS.connect < Duration::from_secs(60),
            "inside the nonce TTL"
        );
        assert_eq!(RUN_LIMITS.poll, Duration::from_secs(2));
    }

    #[test]
    fn cap_cuts_on_a_char_boundary() {
        let s = "é".repeat(EVENT_ERROR_MAX);
        let c = cap(&s, EVENT_ERROR_MAX);
        assert!(c.len() <= EVENT_ERROR_MAX);
        assert!(c.chars().all(|ch| ch == 'é'));
        assert_eq!(cap("short", EVENT_ERROR_MAX), "short");
    }
}
