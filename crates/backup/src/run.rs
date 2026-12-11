//! The run executor (spec §8.1–8.3): the 30 s tick, the queue, one run at a
//! time from `queued` to its final state, and startup recovery.
//!
//! A self run, in order: `SelfCopyPrepare` → `VACUUM INTO` the job's
//! self-copy dir → the audit head and group tags → the [`JobDriver`]
//! (offer the spec, register the nonce, `WorkerStart`, collect the worker's
//! results while polling `JobStatus`) → `StagingRemove` (always) → the
//! run's final state → events.
//!
//! Each destination's result is written in its own transaction as its
//! `DestResult` frame arrives (its run row, the snapshot cache, the
//! forgotten snapshots and its auth state), so a crash mid-run keeps every
//! result the worker already reported. The final transaction only fills in
//! the destinations without a result and finishes the run.
//!
//! An unreachable agent or an unserved worker socket never loses a run: the
//! run goes back to the queue and pick-up backs off, and the self plan's
//! `next_run_at` moves on only once a scheduled run actually ran. A run
//! that has waited a day that way fails with `agent_unavailable` (one
//! Critical `backup.failed`), and the schedule moves on.
//!
//! [`recover`] fails interrupted runs but does not move the schedule: a
//! scheduled run cut off by a restart left `next_run_at` in the past, so
//! the first tick after the restart queues it again at once. A crash that
//! repeats on every run therefore repeats on every restart (accepted: each
//! attempt is a failed run with its own Critical event, and a crash loop
//! is visible anyway).
//!
//! The executor writes no audit row: runs are observations (events), and a
//! caller that queues a run on someone's behalf audits that in its own
//! transaction ([`enqueue_in`]). No transaction is held across an agent,
//! secret-store or event call. Every exit finishes the run, so no run stays
//! `running` (which would block its plan through the not-queued-twice
//! rule); only a busy or unreachable agent puts it back in the queue. The
//! one exception is a run a restart cut off whose worker the agent cannot
//! yet vouch for as ended: it stays `running` and holds back every other
//! run until [`recover`] settles it (bounded by the run limits).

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

use crate::SELF_PLAN_ID;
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

/// Back-off after the agent was busy or unreachable: 30 s, doubling, at
/// most 5 min.
const BACKOFF_FIRST: i64 = 30;
const BACKOFF_MAX: i64 = 300;

/// The only data dir the agent's self-copy and local-key binds work with
/// (agent `dirs::SELF_COPY_BASE`, `unit_spec::LOCAL_KEY`).
pub const AGENT_DATA_DIR: &str = "/var/lib/aio-ops";

/// The `error` of an event is at most 1 KB (spec §16.1).
const EVENT_ERROR_MAX: usize = 1024;

/// Stable run errors.
pub const ERR_INTERRUPTED: &str = "interrupted";
pub const ERR_DATA_DIR_UNSUPPORTED: &str = "data_dir_unsupported";
pub const ERR_AGENT_UNAVAILABLE: &str = "agent_unavailable";

/// How long a run may wait in the queue for an unavailable agent or worker
/// socket before it fails with [`ERR_AGENT_UNAVAILABLE`].
pub const UNAVAILABLE_GIVE_UP: Duration = Duration::from_secs(24 * 3600);
/// `skip_reason` values.
pub const SKIP_NO_CHANGES: &str = "no changes";
pub const SKIP_NO_DESTINATION: &str = "no_destination";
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
    /// The data dir the agent's binds use ([`AGENT_DATA_DIR`] in
    /// production). Self runs need `data_dir` to equal it.
    pub agent_data_dir: PathBuf,
    pub limits: JobLimits,
    worker_available: Arc<AtomicBool>,
    backoff: Mutex<Backoff>,
}

impl RunCtx {
    /// A context whose worker socket counts as served; see
    /// [`RunCtx::with_worker_flag`]. `agent_data_dir` is the dir the
    /// agent's self-copy and local-key paths live in: the server passes
    /// [`AGENT_DATA_DIR`]; tests on a temp data dir pass that dir.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: SqlitePool,
        agent: Arc<dyn AgentPort>,
        hub: Arc<Hub>,
        nonces: Arc<NonceRegistry>,
        jobs: Arc<WorkerJobs>,
        clock: Arc<dyn Clock>,
        data_dir: PathBuf,
        agent_data_dir: PathBuf,
    ) -> Self {
        Self {
            db,
            agent,
            hub,
            nonces,
            jobs,
            clock,
            data_dir,
            agent_data_dir,
            limits: RUN_LIMITS,
            worker_available: Arc::new(AtomicBool::new(true)),
            backoff: Mutex::new(Backoff::default()),
        }
    }

    /// Shares the server's "worker socket is served" flag: while it is
    /// false, runs stay queued (with back-off) and the agent is not called.
    #[must_use]
    pub fn with_worker_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.worker_available = flag;
        self
    }

    /// Whether self runs can work: the server's data dir is the one the
    /// agent binds from. When not, self runs fail with
    /// `data_dir_unsupported`.
    #[must_use]
    pub fn data_dir_supported(&self) -> bool {
        self.data_dir == self.agent_data_dir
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
    /// No run was picked up (none queued, or backing off).
    Idle,
    /// This run was executed and ended in this state.
    Ran(String, RunState),
    /// The agent was busy: the run is queued again and pick-up backs off.
    Busy,
    /// The agent or the worker socket was unreachable: the run is queued
    /// again and pick-up backs off.
    Unavailable,
}

/// Why a run went back to the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requeue {
    Busy,
    Unavailable,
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
/// next 02:15 UTC. When it is due and the plan has no run queued or
/// running, a `schedule` run is queued. `next_run_at` is left alone here:
/// it moves to the first 02:15 after now only once that run actually ran
/// ([`advance_schedule`]), so an overdue run after downtime is never lost
/// to an agent that is not up yet, and runs once.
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
    match plan.next_run_at {
        None => {
            let next = next_daily_utc(now, SELF_HOUR, SELF_MINUTE).unix_timestamp();
            plans::set_next_run_at(&mut tx, &plan.id, Some(next)).await?;
        }
        Some(due) if due <= now_s => {
            if runs::active_for_plan(&mut tx, &plan.id).await? {
                // Its run is still queued (or another one is running).
                return Ok(());
            }
            let run =
                runs::insert_queued(&mut tx, &plan.id, RunTrigger::Schedule, None, now_s).await?;
            debug!(run_id = run.id, "self plan due");
        }
        Some(_) => return Ok(()),
    }
    tx.commit().await?;
    Ok(())
}

/// After a scheduled self run ran (any final state), the next run is the
/// first 02:15 UTC after now.
async fn advance_schedule(ctx: &RunCtx, run: &RunRow) {
    if run.trigger != RunTrigger::Schedule || run.plan_id != SELF_PLAN_ID {
        return;
    }
    let next = next_daily_utc(ctx.clock.now(), SELF_HOUR, SELF_MINUTE).unix_timestamp();
    let r = async {
        let mut c = ctx.db.acquire().await?;
        plans::set_next_run_at(&mut c, &run.plan_id, Some(next)).await
    }
    .await;
    if let Err(e) = r {
        warn!(error = %e, "cannot move the self plan's next run");
    }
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
    // A run left `running` by a restart whose worker may still run: no
    // other run starts until recovery settles it (a second worker would
    // race the first on the same repositories).
    if recover_detail(ctx).await.1 > 0 {
        back_off(ctx);
        return Tick::Unavailable;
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
    let (state, requeue) = execute_detail(ctx, &run.id).await;
    if let Some(why) = requeue {
        let delay = back_off(ctx);
        info!(run_id = run.id, delay, reason = ?why, "backup run stays queued");
        match why {
            Requeue::Busy => Tick::Busy,
            Requeue::Unavailable => Tick::Unavailable,
        }
    } else {
        *ctx.backoff() = Backoff::default();
        Tick::Ran(run.id, state)
    }
}

/// Starts or lengthens the pick-up back-off; returns the delay in seconds.
fn back_off(ctx: &RunCtx) -> i64 {
    let mut b = ctx.backoff();
    let delay = BACKOFF_FIRST
        .saturating_mul(1 << b.streak.min(5))
        .min(BACKOFF_MAX);
    b.streak = b.streak.saturating_add(1);
    b.until = ctx.now() + delay;
    delay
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

/// How often, and how many times, `StagingRemove` is asked again while the
/// agent still holds the job: the worker's `Done` can arrive before the
/// agent's watch (every 2 s) has seen the unit end.
const STAGING_RETRY: Duration = Duration::from_millis(500);
const STAGING_TRIES: u32 = 20;

/// Best effort: deletes the job's self-copy dir, waiting (up to
/// `STAGING_TRIES` × `STAGING_RETRY`) while the agent answers `job_running`.
async fn staging_remove(ctx: &RunCtx, job_id: &str) {
    for attempt in 1..=STAGING_TRIES {
        let op = BackupOp::StagingRemove {
            job_id: job_id.to_owned(),
        };
        match agent_call(ctx, op).await {
            Ok(_) => return,
            Err(AgentFailure::Agent(AgentError::Refused(r)))
                if r.reason == "job_running" && attempt < STAGING_TRIES =>
            {
                tokio::time::sleep(STAGING_RETRY).await;
            }
            Err(e) => {
                warn!(job_id, error = %e, "StagingRemove failed; the self copy may remain");
                return;
            }
        }
    }
}

/// What recovery could tell about an interrupted run's worker.
enum JobFate {
    /// The agent gave a definitive answer and any live unit was stopped:
    /// the run can be finished and its self copy removed.
    Ended,
    /// The agent could not say (a bus or socket error, an unexpected
    /// reply, or a failed cancel): the worker may still run.
    Undecided,
}

/// Asks the agent about an interrupted run's job and stops a unit still
/// starting or running. `Unknown` is definitive: the agent answers it only
/// when systemd has no such unit.
async fn settle_job(ctx: &RunCtx, job: &str) -> JobFate {
    let status = agent_call(
        ctx,
        BackupOp::JobStatus {
            job_id: job.to_owned(),
        },
    )
    .await;
    match status {
        Ok(BackupResult::Job(s)) if matches!(s.state, JobPhase::Starting | JobPhase::Running) => {
            let op = BackupOp::JobCancel {
                job_id: job.to_owned(),
            };
            match agent_call(ctx, op).await {
                Ok(_) => JobFate::Ended,
                Err(e) => {
                    warn!(job_id = job, error = %e, "cannot cancel an interrupted backup job");
                    JobFate::Undecided
                }
            }
        }
        Ok(BackupResult::Job(_)) => JobFate::Ended,
        Ok(_) => {
            warn!(
                job_id = job,
                "unexpected reply to JobStatus of an interrupted job"
            );
            JobFate::Undecided
        }
        Err(e) => {
            warn!(job_id = job, error = %e, "JobStatus of an interrupted job failed");
            JobFate::Undecided
        }
    }
}

/// Startup (and every tick while one is left): every run still `running`
/// was cut off by a restart (its spec and socket link lived in the old
/// process), so each becomes `failed` with error `interrupted`. For a run
/// with an agent job, `JobStatus` is asked first (it also releases the
/// agent's job slot), a unit still starting or running is cancelled, and
/// the job's self-copy dir is removed.
///
/// When the agent cannot answer definitively, the worker may still run, so
/// the run stays `running`, its self copy stays, and [`tick`] starts no
/// other run until a later pass settles it. The wait is bounded: once the
/// run limits' overall bound (the unit's `RuntimeMaxUSec` plus a margin)
/// has passed since the run started, systemd has stopped any worker, and
/// the run is finished anyway. Returns the number of runs recovered.
pub async fn recover(ctx: &RunCtx) -> usize {
    recover_detail(ctx).await.0
}

/// [`recover`], also returning how many runs are left `running`.
async fn recover_detail(ctx: &RunCtx) -> (usize, usize) {
    let interrupted = async {
        let mut c = ctx.db.acquire().await?;
        runs::interrupted(&mut c).await
    }
    .await;
    let interrupted = match interrupted {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "cannot list interrupted backup runs");
            return (0, 0);
        }
    };
    let overall = i64::try_from(ctx.limits.overall.as_secs()).unwrap_or(i64::MAX);
    let (mut n, mut left) = (0, 0);
    for run in interrupted {
        if let Some(job) = &run.agent_job_id {
            let fate = settle_job(ctx, job).await;
            let capped = run
                .started_at
                .is_some_and(|s| ctx.now() > s.saturating_add(overall));
            if matches!(fate, JobFate::Undecided) && !capped {
                info!(
                    run_id = run.id,
                    job_id = job,
                    "interrupted backup run kept until the agent can tell its worker ended"
                );
                left += 1;
                continue;
            }
            staging_remove(ctx, job).await;
        }
        let plan = load_plan(ctx, &run.plan_id).await;
        // `fail_all` with no destination list touches only rows still
        // `pending`: results the worker reported before the restart were
        // written as they arrived and are kept.
        match fail_all(ctx, &run, plan.as_ref(), &[], ERR_INTERRUPTED).await {
            Ok(_) => n += 1,
            Err(e) => {
                warn!(run_id = run.id, error = %e, "cannot finish an interrupted run");
                left += 1;
            }
        }
    }
    (n, left)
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
    /// Queue the run again (the agent was busy or unreachable).
    Requeue(Requeue),
    /// The run fails with this (redacted) error.
    Fail(String),
}

/// What went into the worker job, and what came back.
struct Prepared {
    spec_dests: Vec<String>,
    /// Destinations that could not be loaded (a secret missing, ...).
    load_failures: BTreeMap<String, String>,
    known: Vec<SecretString>,
    /// Results written as their frames arrived, by destination id.
    written: HashMap<String, DestResult>,
    /// The snapshot cache's `paths` and `tags` (JSON).
    paths: String,
    tags: String,
}

/// Executes a queued or claimed (`running`) run to its final state and
/// returns it. `Queued` means the agent was busy or unreachable and the run
/// is queued again. A run in any other state is left alone and its state
/// returned.
pub async fn execute(ctx: &RunCtx, run_id: &str) -> RunState {
    execute_detail(ctx, run_id).await.0
}

async fn execute_detail(ctx: &RunCtx, run_id: &str) -> (RunState, Option<Requeue>) {
    let (state, requeue) = match execute_inner(ctx, run_id).await {
        Ok(r) => r,
        Err(e) => {
            warn!(run_id, error = %e, "backup run failed");
            let state = match get_run(ctx, run_id).await {
                Some(run) => {
                    let plan = load_plan(ctx, &run.plan_id).await;
                    let msg = redact_error(&e.to_string(), &[]);
                    fail_all(ctx, &run, plan.as_ref(), &[], &msg)
                        .await
                        .unwrap_or(RunState::Failed)
                }
                None => RunState::Failed,
            };
            (state, None)
        }
    };
    if requeue.is_none()
        && let Some(run) = get_run(ctx, run_id).await
        && run.state != RunState::Queued
        && run.state != RunState::Running
    {
        advance_schedule(ctx, &run).await;
    }
    (state, requeue)
}

async fn get_run(ctx: &RunCtx, run_id: &str) -> Option<RunRow> {
    let mut c = ctx.db.acquire().await.ok()?;
    runs::get(&mut c, run_id).await.ok().flatten()
}

async fn load_plan(ctx: &RunCtx, plan_id: &str) -> Option<PlanRow> {
    let mut c = ctx.db.acquire().await.ok()?;
    plans::get(&mut c, plan_id).await.ok().flatten()
}

/// Puts the run back in the queue, unless it has waited
/// [`UNAVAILABLE_GIVE_UP`] for an unavailable agent: then it fails with
/// `agent_unavailable` (one Critical `backup.failed`, and the schedule
/// moves on). `runs::requeue` keeps `queued_at`, so the age counts from
/// when the run was first queued.
async fn requeue(
    ctx: &RunCtx,
    run: &RunRow,
    plan: &PlanRow,
    dests: &[DestinationRow],
    why: Requeue,
) -> Result<(RunState, Option<Requeue>), RunError> {
    let limit = i64::try_from(UNAVAILABLE_GIVE_UP.as_secs()).unwrap_or(i64::MAX);
    if why == Requeue::Unavailable && ctx.now() > run.queued_at.saturating_add(limit) {
        warn!(
            run_id = run.id,
            "backup run waited a day for the agent; failing it"
        );
        let state = fail_all(ctx, run, Some(plan), dests, ERR_AGENT_UNAVAILABLE).await?;
        return Ok((state, None));
    }
    let mut c = ctx.db.acquire().await?;
    runs::requeue(&mut c, &run.id).await?;
    Ok((RunState::Queued, Some(why)))
}

async fn execute_inner(
    ctx: &RunCtx,
    run_id: &str,
) -> Result<(RunState, Option<Requeue>), RunError> {
    let mut c = ctx.db.acquire().await?;
    let Some(run) = runs::get(&mut c, run_id).await? else {
        warn!(run_id, "no such backup run");
        return Ok((RunState::Failed, None));
    };
    match run.state {
        RunState::Queued => {
            if !runs::mark_running(&mut c, run_id, ctx.now()).await? {
                // Someone else took it first.
                let now = runs::get(&mut c, run_id)
                    .await?
                    .map_or(RunState::Failed, |r| r.state);
                return Ok((now, None));
            }
        }
        RunState::Running => {}
        other => return Ok((other, None)),
    }
    let plan = plans::get(&mut c, &run.plan_id).await?;
    let dests = plans::destinations_of(&mut c, &run.plan_id).await?;
    drop(c);

    fn done(s: RunState) -> Result<(RunState, Option<Requeue>), RunError> {
        Ok((s, None))
    }
    let Some(plan) = plan else {
        return done(fail_all(ctx, &run, None, &dests, "the plan no longer exists").await?);
    };
    if plan.kind != "self" {
        // User plans arrive in M4b.
        return done(fail_all(ctx, &run, Some(&plan), &dests, "unsupported plan kind").await?);
    }
    // Before any agent call.
    if !ctx.data_dir_supported() {
        return done(fail_all(ctx, &run, Some(&plan), &dests, ERR_DATA_DIR_UNSUPPORTED).await?);
    }
    if dests.is_empty() {
        return done(skip_no_destination(ctx, &run, &plan).await?);
    }
    if !ctx.worker_available.load(Ordering::Acquire) {
        return requeue(ctx, &run, &plan, &dests, Requeue::Unavailable).await;
    }

    // One job id for the agent job, the self copy, `SelfData` and the spec,
    // recorded first so a restart can clean up after it.
    let job_id = ids::new_id();
    {
        let mut c = ctx.db.acquire().await?;
        if !runs::set_running(&mut c, run_id, &job_id).await? {
            // No longer running (finished or requeued elsewhere): leave it.
            let now = runs::get(&mut c, run_id)
                .await?
                .map_or(RunState::Failed, |r| r.state);
            return Ok((now, None));
        }
    }
    let outcome = self_job(ctx, &run, &plan, &dests, &job_id).await;
    staging_remove(ctx, &job_id).await;
    match outcome {
        Err(Abort::Requeue(why)) => requeue(ctx, &run, &plan, &dests, why).await,
        Err(Abort::Fail(msg)) => done(fail_all(ctx, &run, Some(&plan), &dests, &msg).await?),
        Ok((prep, report)) => done(record(ctx, &run, &plan, &dests, prep, &report).await?),
    }
}

/// No destination: the run is `skipped` (`no_destination`), nothing goes to
/// the agent, and one Warning `backup.no_destination` is emitted when the
/// plan enters that state (its previous run was not skipped for it).
async fn skip_no_destination(
    ctx: &RunCtx,
    run: &RunRow,
    plan: &PlanRow,
) -> Result<RunState, RunError> {
    let now = ctx.now();
    let mut tx = ctx.db.begin_with("BEGIN IMMEDIATE").await?;
    let previous = runs::previous_finished(&mut tx, &plan.id, &run.id).await?;
    runs::settle_pending(&mut tx, &run.id, DestState::Skipped, None).await?;
    runs::finish(
        &mut tx,
        &run.id,
        &RunFinish {
            state: RunState::Skipped,
            ended_at: now,
            bytes_new: None,
            bytes_total: None,
            files: None,
            error: None,
            skip_reason: Some(SKIP_NO_DESTINATION.to_owned()),
        },
    )
    .await?;
    tx.commit().await?;
    let entering = previous
        .as_ref()
        .is_none_or(|p| p.skip_reason.as_deref() != Some(SKIP_NO_DESTINATION));
    if entering {
        let data = json!({
            "plan": plan.name,
            "destinations": [],
            "error": "The plan has no destination, so nothing is backed up.",
            "run_id": run.id,
        });
        ctx.hub
            .events()
            .emit("backup.no_destination", &plan.name, Severity::Warning, data)
            .await;
    }
    info!(run_id = run.id, "backup run skipped: no destination");
    Ok(RunState::Skipped)
}

fn unavailable(e: &AgentFailure) -> bool {
    matches!(e, AgentFailure::Unavailable(_))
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
    agent_call(ctx, op).await.map_err(|e| {
        if unavailable(&e) {
            Abort::Requeue(Requeue::Unavailable)
        } else {
            fail(format!("cannot prepare the self copy: {}", agent_text(&e)))
        }
    })?;
    let copy = selfdata::copy_path(&ctx.data_dir, job_id).map_err(|e| fail(e.to_string()))?;
    selfdata::vacuum_into(&ctx.db, &copy)
        .await
        .map_err(|e| fail(format!("cannot copy the database: {e}")))?;

    // 2. The tags: the group, the run, the audit head. The head is read
    //    after `VACUUM INTO`, so `audit-head` may be a row or two ahead of
    //    the copy, never behind it (accepted, ruling 7).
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
        dest::local_roots(&*ctx.agent).await.map_err(|e| match e {
            DestError::AgentUnavailable(_) => Abort::Requeue(Requeue::Unavailable),
            e => fail(format!("cannot read the local repo roots: {e}")),
        })?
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
    // Results go to the writer as they arrive; the sender drops with the
    // callback when the driver returns, which ends the writer.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<WorkerEvent>();
    let on_event = move |ev: &WorkerEvent| {
        if matches!(ev, WorkerEvent::Connected | WorkerEvent::DestResult { .. }) {
            let _ = tx.send(ev.clone());
        }
    };
    let paths = json_list(sources.iter().map(|p| p.to_string_lossy().into_owned()));
    let tags = json_list(tags.iter().cloned());
    let writer = Writer {
        ctx,
        run,
        plan,
        dests,
        known: &known,
        paths: paths.clone(),
        tags: tags.clone(),
    };
    let (report, written) = tokio::join!(
        driver.run(spec, start, ctx.limits, None, on_event),
        writer.consume(rx)
    );
    let report = match report {
        Ok(r) => r,
        Err(JobError::Busy) => return Err(Abort::Requeue(Requeue::Busy)),
        Err(JobError::Refused(r)) => {
            return Err(Abort::Fail(format!("the agent refused: {}", r.reason)));
        }
        Err(JobError::Agent(e)) if unavailable(&e) => {
            return Err(Abort::Requeue(Requeue::Unavailable));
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
            written,
            paths,
            tags,
        },
        report,
    ))
}

fn json_list(items: impl Iterator<Item = String>) -> String {
    serde_json::to_string(&items.collect::<Vec<_>>()).unwrap_or_else(|_| "[]".to_owned())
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
#[derive(Debug, Clone)]
struct DestResult {
    id: String,
    label: String,
    state: DestState,
    error: Option<String>,
    snapshot: Option<SavedInfo>,
    forgotten: Vec<String>,
    /// The redacted worker error of an auth failure.
    auth_expired: Option<String>,
    duration_ms: Option<i64>,
    ok: bool,
}

impl DestResult {
    fn plain(d: &DestinationRow, state: DestState, error: Option<String>, ok: bool) -> Self {
        Self {
            id: d.id.clone(),
            label: d.label.clone(),
            state,
            error,
            snapshot: None,
            forgotten: Vec::new(),
            auth_expired: None,
            duration_ms: None,
            ok,
        }
    }

    /// A worker's outcome for `d`, its errors redacted with `known`.
    fn from_outcome(d: &DestinationRow, o: &DestOutcome, known: &[SecretString]) -> Self {
        match o {
            DestOutcome::Saved { forgotten, .. } => Self {
                snapshot: saved_info(o),
                forgotten: forgotten.clone(),
                ..Self::plain(d, DestState::Ok, None, true)
            },
            DestOutcome::Unchanged => Self::plain(d, DestState::Skipped, None, true),
            DestOutcome::Failed {
                auth_expired,
                error,
                ..
            } => {
                let redacted = redact_known(error, known);
                let shown = if *auth_expired {
                    format!("{} needs you to sign in again.", d.label)
                } else {
                    redacted.clone()
                };
                Self {
                    snapshot: saved_info(o),
                    auth_expired: auth_expired.then_some(redacted),
                    ..Self::plain(d, DestState::Failed, Some(shown), false)
                }
            }
        }
    }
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

/// Writes one destination's result on `db`: its run row, the snapshot
/// cache, the snapshots its `Saved` outcome forgot, and its auth state.
/// Returns whether its auth state moved to `expired`. A destination deleted
/// since the run started (its run row and snapshots cascaded away) is
/// skipped: checked in the caller's transaction, so the delete cannot land
/// between the check and the writes.
#[allow(clippy::too_many_arguments)]
async fn write_dest(
    db: &mut SqliteConnection,
    run: &RunRow,
    plan: &PlanRow,
    r: &DestResult,
    paths: &str,
    tags: &str,
    now: i64,
) -> crate::Result<bool> {
    if dest_rows::get(db, &r.id).await?.is_none() {
        debug!(
            run_id = run.id,
            dest_id = r.id,
            "result for a deleted destination skipped"
        );
        return Ok(false);
    }
    runs::set_destination_result(
        db,
        &run.id,
        &r.id,
        r.state,
        r.snapshot.as_ref().map(|s| s.restic_id.as_str()),
        r.snapshot.as_ref().map(|s| to_i64(s.bytes_new)),
        r.duration_ms,
        r.error.as_deref(),
    )
    .await?;
    if let Some(s) = &r.snapshot {
        snapshots::upsert_many(
            db,
            &[SnapshotRow {
                id: ids::new_id(),
                destination_id: r.id.clone(),
                restic_id: s.restic_id.clone(),
                plan_id: Some(plan.id.clone()),
                run_id: Some(run.id.clone()),
                time: s.time,
                paths: paths.to_owned(),
                tags: tags.to_owned(),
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
        snapshots::mark_forgotten(db, &r.id, &r.forgotten, now).await?;
    }
    if let Some(e) = &r.auth_expired {
        return dest_rows::mark_auth_expired(db, &r.id, e).await;
    }
    if r.ok {
        dest_rows::mark_auth_ok(db, &r.id).await?;
    }
    Ok(false)
}

/// Emits `backup.destination_auth_expired` for one destination.
async fn emit_auth_expired(ctx: &RunCtx, run: &RunRow, plan: &PlanRow, r: &DestResult) {
    let data = json!({
        "plan": plan.name,
        "destinations": [{"id": r.id, "label": r.label}],
        "error": r.auth_expired.as_deref().map(|e| cap(e, EVENT_ERROR_MAX)),
        "run_id": run.id,
    });
    ctx.hub
        .events()
        .emit(
            "backup.destination_auth_expired",
            &plan.name,
            Severity::Warning,
            data,
        )
        .await;
}

/// Writes each destination's result in its own transaction as its frame
/// arrives.
struct Writer<'a> {
    ctx: &'a RunCtx,
    run: &'a RunRow,
    plan: &'a PlanRow,
    dests: &'a [DestinationRow],
    known: &'a [SecretString],
    paths: String,
    tags: String,
}

impl Writer<'_> {
    async fn consume(
        self,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<WorkerEvent>,
    ) -> HashMap<String, DestResult> {
        let mut written = HashMap::new();
        let mut mark = Instant::now();
        while let Some(ev) = rx.recv().await {
            let (dest_id, outcome) = match ev {
                WorkerEvent::Connected => {
                    mark = Instant::now();
                    continue;
                }
                WorkerEvent::DestResult { dest_id, outcome } => (dest_id, outcome),
                WorkerEvent::Progress { .. } | WorkerEvent::Done => continue,
            };
            let Some(d) = self.dests.iter().find(|d| d.id == dest_id) else {
                debug!(dest_id, "result for a destination not in the run");
                continue;
            };
            let mut r = DestResult::from_outcome(d, &outcome, self.known);
            r.duration_ms = Some(i64::try_from(mark.elapsed().as_millis()).unwrap_or(i64::MAX));
            mark = Instant::now();
            match self.write(&r).await {
                Ok(expired) => {
                    if expired {
                        emit_auth_expired(self.ctx, self.run, self.plan, &r).await;
                    }
                    written.insert(r.id.clone(), r);
                }
                // Left for the final transaction to write.
                Err(e) => {
                    warn!(run_id = self.run.id, dest_id, error = %e, "cannot write a destination result")
                }
            }
        }
        written
    }

    async fn write(&self, r: &DestResult) -> crate::Result<bool> {
        let now = self.ctx.now();
        let mut tx = self.ctx.db.begin_with("BEGIN IMMEDIATE").await?;
        let expired = write_dest(
            &mut tx,
            self.run,
            self.plan,
            r,
            &self.paths,
            &self.tags,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(expired)
    }
}

/// Finishes a job that ran: the destinations without a written result get
/// one, the run gets its final state, then the run's event.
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
    // Destinations deleted while the run went on take no part in its state.
    let mut live = Vec::with_capacity(dests.len());
    {
        let mut c = ctx.db.acquire().await?;
        for d in dests {
            if dest_rows::get(&mut c, &d.id).await?.is_some() {
                live.push(d);
            } else {
                info!(
                    run_id = run.id,
                    dest_id = d.id,
                    "destination deleted during the run"
                );
            }
        }
    }
    // (result, already written)
    let results: Vec<(DestResult, bool)> = live
        .into_iter()
        .map(|d| {
            if let Some(w) = prep.written.get(&d.id) {
                return (w.clone(), true);
            }
            if let Some(e) = prep.load_failures.get(&d.id) {
                let e = redact_known(e, &prep.known);
                return (
                    DestResult::plain(d, DestState::Failed, Some(e), false),
                    false,
                );
            }
            if prep.spec_dests.contains(&d.id)
                && let Some(o) = report.outcome(&d.id)
            {
                // Reported, but its own write failed: write it now.
                return (DestResult::from_outcome(d, o, &prep.known), false);
            }
            (
                DestResult::plain(d, DestState::Failed, Some(end_msg.clone()), false),
                false,
            )
        })
        .collect();

    let ok = results.iter().filter(|(r, _)| r.ok).count();
    let failed = results.len() - ok;
    let any_saved = results
        .iter()
        .any(|(r, _)| r.ok && r.state == DestState::Ok);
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
            for (r, _) in results.iter().filter(|(r, _)| !r.ok) {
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
    let saved: Vec<&SavedInfo> = results
        .iter()
        .filter_map(|(r, _)| r.snapshot.as_ref())
        .collect();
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

    let mut expired = Vec::new();
    let mut tx = ctx.db.begin_with("BEGIN IMMEDIATE").await?;
    for (r, written) in &results {
        if !*written && write_dest(&mut tx, run, plan, r, &prep.paths, &prep.tags, now).await? {
            expired.push(r);
        }
    }
    runs::settle_pending(&mut tx, &run.id, DestState::Skipped, None).await?;
    runs::finish(&mut tx, &run.id, &finish).await?;
    tx.commit().await?;

    for r in expired {
        emit_auth_expired(ctx, run, plan, r).await;
    }
    let kind = match state {
        RunState::Failed => Some(("backup.failed", Severity::Critical)),
        RunState::Partial => Some(("backup.partial", Severity::Warning)),
        _ => None,
    };
    if let Some((kind, severity)) = kind {
        let list: Vec<Value> = results
            .iter()
            .map(|(r, _)| json!({"id": r.id, "label": r.label, "state": r.state.as_str()}))
            .collect();
        let data = json!({
            "plan": plan.name,
            "destinations": list,
            "error": finish.error.as_deref().map(|e| cap(e, EVENT_ERROR_MAX)),
            "run_id": run.id,
        });
        ctx.hub
            .events()
            .emit(kind, &plan.name, severity, data)
            .await;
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
/// every destination in `dests` and every row still pending, and emits
/// `backup.failed`. Rows already final are kept.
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
        // A destination deleted since the run started has no row to fail.
        if dest_rows::get(&mut tx, &d.id).await?.is_none() {
            continue;
        }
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
