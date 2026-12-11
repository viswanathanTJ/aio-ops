//! The job driver: one worker job from spec to results.
//!
//! In this order: offer the spec on `backup.sock` (so it is waiting before
//! any worker exists), register the job's one-time nonce, ask the agent to
//! start the worker (`WorkerStart`), then collect the worker's frames while
//! polling `JobStatus`, every wait bounded by [`JobLimits`].
//!
//! The spec leaves only through the socket to the worker that presents the
//! nonce. Every early exit (a refused start, a worker that never connects,
//! a cancel before it connects, or the caller dropping the future) drops the
//! [`JobLink`](crate::socket::JobLink), which withdraws the pending spec,
//! and removes the nonce, so a late worker gets nothing.
//!
//! The destination test (`/test`) uses it now; the run executor reuses it.

use std::time::Duration;

use aio_ops_proto::AgentError;
use aio_ops_proto::Refusal;
use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, JobState, LocalRepo, Source, WorkerKind, WorkerStart,
};
use aio_ops_proto::secret::SecretBytes;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::debug;

use crate::agent::{AgentFailure, AgentPort};
use crate::nonce::NonceRegistry;
use crate::socket::{OfferError, WorkerEvent, WorkerJobs};
use crate::worker_proto::{DestOutcome, JobKind, JobSpec};

/// The bounds of one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLimits {
    /// The worker must present its nonce within this time of the start.
    pub connect: Duration,
    /// The whole job, start to last result.
    pub overall: Duration,
    /// How often `JobStatus` is polled.
    pub poll: Duration,
    /// After the agent reports the unit ended (or after a cancel), how long
    /// the frames still in flight may take to arrive.
    pub grace: Duration,
}

impl JobLimits {
    /// The destination test: the whole probe answers within 30 s.
    pub const PROBE: Self = Self {
        connect: Duration::from_secs(20),
        overall: Duration::from_secs(30),
        poll: Duration::from_secs(1),
        grace: Duration::from_secs(3),
    };
}

/// What the agent gives the worker besides the spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartParams {
    pub sources: Vec<Source>,
    /// Every local destination of the spec, so the unit may write it.
    pub local_repos: Vec<LocalRepo>,
    pub include_local_key: bool,
}

/// How the job ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobEnd {
    /// The worker reported every destination.
    Done,
    /// The worker's stream ended, or the unit ended, without `Done`. The
    /// phase is the agent's last answer (`Unknown` when it never gave one).
    WorkerExited(JobPhase),
    /// No worker presented the nonce within [`JobLimits::connect`].
    NeverConnected,
    /// [`JobLimits::overall`] passed; the job was cancelled.
    TimedOut,
    /// The caller cancelled.
    Cancelled,
}

/// The results of one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobReport {
    pub job_id: String,
    /// One per destination the worker reported, in its order.
    pub results: Vec<(String, DestOutcome)>,
    pub end: JobEnd,
    /// The agent's last `JobStatus` answer, if any.
    pub status: Option<JobState>,
}

impl JobReport {
    /// The outcome reported for `dest_id`.
    #[must_use]
    pub fn outcome(&self, dest_id: &str) -> Option<&DestOutcome> {
        self.results
            .iter()
            .find(|(id, _)| id == dest_id)
            .map(|(_, o)| o)
    }
}

/// Why the job did not start.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// The spec was refused before anything was offered.
    #[error("{0}")]
    Offer(#[from] OfferError),
    #[error("cannot make a nonce: {0}")]
    Nonce(std::io::Error),
    /// The agent's job slots are taken.
    #[error("the agent is busy")]
    Busy,
    /// The agent declined with a stable reason (`path_denied`, `rate_limited`,
    /// `systemd_unavailable`, ...).
    #[error("the agent refused: {}", .0.reason)]
    Refused(Refusal),
    /// Any other agent error, or no answer.
    #[error("{0}")]
    Agent(AgentFailure),
}

/// Removes the job's nonce however the driver exits.
struct NonceGuard<'a> {
    nonces: &'a NonceRegistry,
    job_id: String,
}

impl Drop for NonceGuard<'_> {
    fn drop(&mut self) {
        self.nonces.remove(&self.job_id);
    }
}

fn is_terminal(p: JobPhase) -> bool {
    matches!(
        p,
        JobPhase::Succeeded | JobPhase::Failed | JobPhase::Cancelled | JobPhase::Unknown
    )
}

async fn cancelled(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(rx) => {
            if rx.wait_for(|c| *c).await.is_err() {
                // The sender is gone: nobody can cancel any more.
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending().await,
    }
}

/// How long a best-effort `JobCancel` may take.
const CANCEL_WAIT: Duration = Duration::from_secs(2);

/// Best effort: tells the agent to stop the unit, waiting at most
/// [`CANCEL_WAIT`].
async fn job_cancel(agent: &dyn AgentPort, job_id: &str) {
    let op = BackupOp::JobCancel {
        job_id: job_id.to_owned(),
    };
    match tokio::time::timeout(CANCEL_WAIT, agent.call(op)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => debug!(job_id, error = %e, "JobCancel failed"),
        Err(_) => debug!(job_id, "JobCancel timed out"),
    }
}

/// The agent and the socket's shared state a job runs on.
#[derive(Clone, Copy)]
pub struct JobDriver<'a> {
    pub agent: &'a dyn AgentPort,
    pub jobs: &'a WorkerJobs,
    pub nonces: &'a NonceRegistry,
}

impl JobDriver<'_> {
    /// Runs one worker job. `on_event` sees every worker event (progress
    /// included) as it arrives. Setting `cancel` to `true` stops the job: before
    /// the worker connects its spec is withdrawn, after it the worker gets
    /// `Cancel` and has [`JobLimits::grace`] to report.
    pub async fn run(
        &self,
        spec: JobSpec,
        start: StartParams,
        limits: JobLimits,
        cancel: Option<watch::Receiver<bool>>,
        on_event: impl FnMut(&WorkerEvent) + Send,
    ) -> Result<JobReport, JobError> {
        run_job(self, spec, start, limits, cancel, on_event).await
    }
}

async fn run_job(
    d: &JobDriver<'_>,
    spec: JobSpec,
    start: StartParams,
    limits: JobLimits,
    mut cancel: Option<watch::Receiver<bool>>,
    mut on_event: impl FnMut(&WorkerEvent) + Send,
) -> Result<JobReport, JobError> {
    let (agent, jobs, nonces) = (d.agent, d.jobs, d.nonces);
    let job_id = spec.job_id.clone();
    let kind = match spec.kind {
        JobKind::Backup => WorkerKind::Backup,
        JobKind::Probe => WorkerKind::Probe,
    };
    // 1. The spec waits on the socket before any worker can exist.
    let mut link = jobs.offer(spec)?;
    // 2. The nonce that will claim it.
    let nonce = NonceRegistry::generate().map_err(JobError::Nonce)?;
    nonces.register(&job_id, *nonce);
    let _guard = NonceGuard {
        nonces,
        job_id: job_id.clone(),
    };
    // 3. The worker. The overall bound starts here and covers every agent
    // call below.
    let t0 = Instant::now();
    let deadline = t0 + limits.overall;
    let op = BackupOp::WorkerStart(WorkerStart {
        job_id: job_id.clone(),
        kind,
        sources: start.sources,
        local_repos: start.local_repos,
        include_local_key: start.include_local_key,
        nonce: SecretBytes::from(&nonce[..]),
    });
    drop(nonce);
    let Ok(started) = tokio::time::timeout_at(deadline, agent.call(op)).await else {
        job_cancel(agent, &job_id).await;
        return Err(JobError::Agent(AgentFailure::Unavailable(
            "WorkerStart timed out".to_owned(),
        )));
    };
    match started {
        Ok(BackupResult::Started { .. }) => {}
        // A reply of the wrong kind is a failure, not an unreachable agent
        // (which a caller retries).
        Ok(_) => {
            job_cancel(agent, &job_id).await;
            return Err(JobError::Agent(AgentFailure::Agent(AgentError::Internal(
                "unexpected reply to WorkerStart".to_owned(),
            ))));
        }
        Err(AgentFailure::Agent(AgentError::Busy)) => return Err(JobError::Busy),
        Err(AgentFailure::Agent(AgentError::Refused(r))) => return Err(JobError::Refused(r)),
        Err(e) => return Err(JobError::Agent(e)),
    }

    // 4. Collect.
    let connect_deadline = t0 + limits.connect;
    let mut next_poll = t0 + limits.poll;
    let mut connected = false;
    let mut results = Vec::new();
    let mut status: Option<JobState> = None;
    let mut ended_at: Option<Instant> = None;
    let mut cancel_at: Option<Instant> = None;
    let phase = |s: &Option<JobState>| s.as_ref().map_or(JobPhase::Unknown, |s| s.state);

    let end = loop {
        let mut wake = deadline.min(next_poll);
        if !connected {
            wake = wake.min(connect_deadline);
        }
        if let Some(t) = ended_at {
            wake = wake.min(t + limits.grace);
        }
        if let Some(t) = cancel_at {
            wake = wake.min(t + limits.grace);
        }
        tokio::select! {
            ev = link.recv() => match ev {
                Some(ev) => {
                    on_event(&ev);
                    match ev {
                        WorkerEvent::Connected => connected = true,
                        WorkerEvent::DestResult { dest_id, outcome } => {
                            results.push((dest_id, outcome));
                        }
                        WorkerEvent::Progress { .. } => {}
                        WorkerEvent::Done => {
                            break if cancel_at.is_some() { JobEnd::Cancelled } else { JobEnd::Done };
                        }
                    }
                }
                None => {
                    break if cancel_at.is_some() {
                        JobEnd::Cancelled
                    } else {
                        JobEnd::WorkerExited(phase(&status))
                    };
                }
            },
            () = cancelled(&mut cancel), if cancel_at.is_none() => {
                if !connected {
                    // The spec is withdrawn when `link` drops on return.
                    job_cancel(agent, &job_id).await;
                    break JobEnd::Cancelled;
                }
                link.cancel();
                cancel_at = Some(Instant::now());
            }
            () = tokio::time::sleep_until(wake) => {
                let now = Instant::now();
                if now >= deadline {
                    link.cancel();
                    job_cancel(agent, &job_id).await;
                    break JobEnd::TimedOut;
                }
                if cancel_at.is_some_and(|t| now >= t + limits.grace) {
                    job_cancel(agent, &job_id).await;
                    break JobEnd::Cancelled;
                }
                if !connected && now >= connect_deadline {
                    job_cancel(agent, &job_id).await;
                    break JobEnd::NeverConnected;
                }
                if ended_at.is_some_and(|t| now >= t + limits.grace) {
                    break if connected {
                        JobEnd::WorkerExited(phase(&status))
                    } else {
                        JobEnd::NeverConnected
                    };
                }
                if now >= next_poll {
                    next_poll = now + limits.poll;
                    let op = BackupOp::JobStatus { job_id: job_id.clone() };
                    match tokio::time::timeout_at(deadline, agent.call(op)).await {
                        Err(_) => debug!(job_id, "JobStatus timed out"),
                        Ok(Ok(BackupResult::Job(s))) => {
                            if is_terminal(s.state) && ended_at.is_none() {
                                ended_at = Some(Instant::now());
                            }
                            status = Some(s);
                        }
                        Ok(Ok(_)) => debug!(job_id, "unexpected reply to JobStatus"),
                        Ok(Err(e)) => debug!(job_id, error = %e, "JobStatus failed"),
                    }
                }
            }
        }
    };
    Ok(JobReport {
        job_id,
        results,
        end,
        status,
    })
}
