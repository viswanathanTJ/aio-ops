// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The agent job table (spec M4 §6.2): at most [`MAX_JOBS`] running jobs and
//! at most [`MAX_WORKERS`] worker. A slot is held by a [`JobGuard`] and freed
//! when the guard drops, so a task watching the job can own it.
//!
//! A job that ends through [`JobGuard::finish`] stays in the table as
//! finished for [`FINISHED_RETENTION`], so `JobStatus` can still report how
//! it ended. A finished entry never counts toward a limit, but its `job_id`
//! cannot be started again while it is kept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aio_ops_proto::backup::JobPhase;
use aio_ops_proto::{AgentError, Refusal};

/// Running jobs of any kind.
pub const MAX_JOBS: usize = 2;
/// Running worker units.
pub const MAX_WORKERS: usize = 1;
/// How long a finished job's outcome is kept.
pub const FINISHED_RETENTION: Duration = Duration::from_secs(3600);

/// What runs the job, and so how it is watched and stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    /// A transient `aio-ops-backup-<job>.service` unit.
    Worker,
    /// A database dump, restore or scratch exec (M4c/M4d).
    Dump,
}

/// How a job ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub phase: JobPhase,
    pub exit_status: Option<i32>,
    pub memory_peak_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
enum Status {
    Running { cancel_requested: bool },
    Finished { outcome: Outcome, at: Instant },
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    kind: JobKind,
    status: Status,
}

impl Entry {
    fn running(&self) -> bool {
        matches!(self.status, Status::Running { .. })
    }
}

type Map = HashMap<String, Entry>;
type Jobs = Arc<Mutex<Map>>;

fn lock(m: &Mutex<Map>) -> MutexGuard<'_, Map> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn prune(jobs: &mut Map, now: Instant) {
    jobs.retain(|_, e| match e.status {
        Status::Running { .. } => true,
        Status::Finished { at, .. } => now.saturating_duration_since(at) < FINISHED_RETENTION,
    });
}

/// Running and recently finished jobs keyed by `job_id`.
#[derive(Debug, Clone, Default)]
pub struct JobTable {
    jobs: Jobs,
}

impl JobTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve a slot for `job_id`.
    ///
    /// # Errors
    /// `Busy` at the job or worker limit; `Refused{reason:"job_exists"}` when
    /// `job_id` is running or kept as finished.
    pub fn try_start(&self, job_id: &str, kind: JobKind) -> Result<JobGuard, AgentError> {
        let mut jobs = lock(&self.jobs);
        prune(&mut jobs, Instant::now());
        if jobs.contains_key(job_id) {
            return Err(AgentError::Refused(Refusal {
                reason: "job_exists".to_owned(),
                detail: String::new(),
            }));
        }
        let (all, workers) = jobs
            .values()
            .filter(|e| e.running())
            .fold((0, 0), |(a, w), e| {
                (a + 1, w + usize::from(e.kind == JobKind::Worker))
            });
        if all >= MAX_JOBS || (kind == JobKind::Worker && workers >= MAX_WORKERS) {
            return Err(AgentError::Busy);
        }
        jobs.insert(
            job_id.to_owned(),
            Entry {
                kind,
                status: Status::Running {
                    cancel_requested: false,
                },
            },
        );
        Ok(JobGuard {
            jobs: Arc::clone(&self.jobs),
            job_id: job_id.to_owned(),
            finished: false,
        })
    }

    /// The kind of the running job `job_id`, or `None` when it is not running.
    #[must_use]
    pub fn kind(&self, job_id: &str) -> Option<JobKind> {
        lock(&self.jobs)
            .get(job_id)
            .filter(|e| e.running())
            .map(|e| e.kind)
    }

    /// How the finished job `job_id` ended, while it is kept.
    #[must_use]
    pub fn outcome(&self, job_id: &str) -> Option<Outcome> {
        let mut jobs = lock(&self.jobs);
        prune(&mut jobs, Instant::now());
        match jobs.get(job_id)?.status {
            Status::Finished { outcome, .. } => Some(outcome),
            Status::Running { .. } => None,
        }
    }

    /// Mark the running job `job_id` as being cancelled. Returns whether it
    /// is running.
    pub fn request_cancel(&self, job_id: &str) -> bool {
        match lock(&self.jobs).get_mut(job_id) {
            Some(Entry {
                status: Status::Running { cancel_requested },
                ..
            }) => {
                *cancel_requested = true;
                true
            }
            _ => false,
        }
    }

    /// Whether a cancel was requested for the running job `job_id`.
    #[must_use]
    pub fn cancel_requested(&self, job_id: &str) -> bool {
        matches!(
            lock(&self.jobs).get(job_id).map(|e| e.status),
            Some(Status::Running {
                cancel_requested: true
            })
        )
    }

    /// Record the outcome of a job this table never ran (a unit left by an
    /// earlier agent process). An existing entry is left alone.
    pub fn record_finished(&self, job_id: &str, kind: JobKind, outcome: Outcome) {
        lock(&self.jobs).entry(job_id.to_owned()).or_insert(Entry {
            kind,
            status: Status::Finished {
                outcome,
                at: Instant::now(),
            },
        });
    }

    /// Number of running jobs.
    #[must_use]
    pub fn running(&self) -> usize {
        lock(&self.jobs).values().filter(|e| e.running()).count()
    }

    /// Drop finished entries older than [`FINISHED_RETENTION`] at `now`.
    #[cfg(test)]
    pub(crate) fn prune_at(&self, now: Instant) {
        prune(&mut lock(&self.jobs), now);
    }
}

/// Holds one job slot; dropping it frees the slot and forgets the job,
/// [`JobGuard::finish`] frees it and keeps the outcome.
#[derive(Debug)]
pub struct JobGuard {
    jobs: Jobs,
    job_id: String,
    finished: bool,
}

impl JobGuard {
    #[must_use]
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    /// End the job with `outcome`, kept for [`FINISHED_RETENTION`].
    pub fn finish(mut self, outcome: Outcome) {
        if let Some(e) = lock(&self.jobs).get_mut(&self.job_id) {
            e.status = Status::Finished {
                outcome,
                at: Instant::now(),
            };
        }
        self.finished = true;
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.finished {
            lock(&self.jobs).remove(&self.job_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DONE: Outcome = Outcome {
        phase: JobPhase::Succeeded,
        exit_status: Some(0),
        memory_peak_bytes: Some(1),
    };

    #[test]
    fn guard_frees_its_slot() {
        let t = JobTable::new();
        let g = t.try_start("a", JobKind::Dump).unwrap();
        assert_eq!(g.job_id(), "a");
        assert_eq!(t.running(), 1);
        drop(g);
        assert_eq!(t.running(), 0);
        assert!(t.try_start("a", JobKind::Dump).is_ok());
    }

    #[test]
    fn a_dump_may_run_beside_a_worker() {
        let t = JobTable::new();
        let _d = t.try_start("d", JobKind::Dump).unwrap();
        let _w = t.try_start("w", JobKind::Worker).unwrap();
        assert_eq!(t.running(), MAX_JOBS);
    }

    #[test]
    fn finished_jobs_are_kept_but_free_their_slot() {
        let t = JobTable::new();
        let g = t.try_start("w", JobKind::Worker).unwrap();
        assert!(t.outcome("w").is_none());
        g.finish(DONE);
        assert_eq!(t.running(), 0);
        assert_eq!(t.kind("w"), None);
        assert_eq!(t.outcome("w"), Some(DONE));
        // The slot is free for another worker; the id is not reusable.
        let _w2 = t.try_start("w2", JobKind::Worker).unwrap();
        let _d = t.try_start("d", JobKind::Dump).unwrap();
        assert!(matches!(
            t.try_start("w", JobKind::Dump).unwrap_err(),
            AgentError::Refused(_)
        ));
    }

    #[test]
    fn finished_jobs_expire_after_the_retention() {
        let t = JobTable::new();
        t.try_start("w", JobKind::Worker).unwrap().finish(DONE);
        t.prune_at(Instant::now() + FINISHED_RETENTION / 2);
        assert_eq!(t.outcome("w"), Some(DONE));
        t.prune_at(Instant::now() + FINISHED_RETENTION + Duration::from_secs(1));
        assert_eq!(t.outcome("w"), None);
        assert!(t.try_start("w", JobKind::Worker).is_ok());
    }

    #[test]
    fn cancel_flag_only_for_running_jobs() {
        let t = JobTable::new();
        assert!(!t.request_cancel("w"));
        let g = t.try_start("w", JobKind::Worker).unwrap();
        assert!(!t.cancel_requested("w"));
        assert!(t.request_cancel("w"));
        assert!(t.cancel_requested("w"));
        g.finish(DONE);
        assert!(!t.cancel_requested("w"));
        assert!(!t.request_cancel("w"));
    }

    #[test]
    fn record_finished_keeps_an_existing_entry() {
        let t = JobTable::new();
        let _g = t.try_start("w", JobKind::Worker).unwrap();
        t.record_finished("w", JobKind::Worker, DONE);
        assert_eq!(t.kind("w"), Some(JobKind::Worker));
        t.record_finished("o", JobKind::Worker, DONE);
        assert_eq!(t.outcome("o"), Some(DONE));
        assert_eq!(t.running(), 1);
    }
}
