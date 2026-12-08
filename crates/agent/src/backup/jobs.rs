// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The agent job table (spec M4 §6.2): at most [`MAX_JOBS`] running jobs and
//! at most [`MAX_WORKERS`] worker. A slot is held by a [`JobGuard`] and freed
//! when the guard drops, so a task watching the job can own it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aio_ops_proto::{AgentError, Refusal};

/// Running jobs of any kind.
pub const MAX_JOBS: usize = 2;
/// Running worker units.
pub const MAX_WORKERS: usize = 1;

/// What runs the job, and so how it is watched and stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    /// A transient `aio-ops-backup-<job>.service` unit.
    Worker,
    /// A database dump, restore or scratch exec (M4c/M4d).
    Dump,
}

type Jobs = Arc<Mutex<HashMap<String, JobKind>>>;

fn lock(m: &Mutex<HashMap<String, JobKind>>) -> MutexGuard<'_, HashMap<String, JobKind>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Running jobs keyed by `job_id`.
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
    /// `job_id` is already running.
    pub fn try_start(&self, job_id: &str, kind: JobKind) -> Result<JobGuard, AgentError> {
        let mut jobs = lock(&self.jobs);
        if jobs.contains_key(job_id) {
            return Err(AgentError::Refused(Refusal {
                reason: "job_exists".to_owned(),
                detail: String::new(),
            }));
        }
        let workers = jobs.values().filter(|k| **k == JobKind::Worker).count();
        if jobs.len() >= MAX_JOBS || (kind == JobKind::Worker && workers >= MAX_WORKERS) {
            return Err(AgentError::Busy);
        }
        jobs.insert(job_id.to_owned(), kind);
        Ok(JobGuard {
            jobs: Arc::clone(&self.jobs),
            job_id: job_id.to_owned(),
        })
    }

    /// The kind of the running job `job_id`, or `None` when it is not running.
    #[must_use]
    pub fn kind(&self, job_id: &str) -> Option<JobKind> {
        lock(&self.jobs).get(job_id).copied()
    }

    /// Number of running jobs.
    #[must_use]
    pub fn running(&self) -> usize {
        lock(&self.jobs).len()
    }
}

/// Holds one job slot; dropping it frees the slot.
#[derive(Debug)]
pub struct JobGuard {
    jobs: Jobs,
    job_id: String,
}

impl JobGuard {
    #[must_use]
    pub fn job_id(&self) -> &str {
        &self.job_id
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        lock(&self.jobs).remove(&self.job_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_frees_its_slot() {
        let t = JobTable::new();
        let g = t.try_start("a", JobKind::Dump).unwrap();
        assert_eq!(g.job_id(), "a");
        assert_eq!(t.running(), 1);
        drop(g);
        assert_eq!(t.running(), 0);
    }

    #[test]
    fn a_dump_may_run_beside_a_worker() {
        let t = JobTable::new();
        let _d = t.try_start("d", JobKind::Dump).unwrap();
        let _w = t.try_start("w", JobKind::Worker).unwrap();
        assert_eq!(t.running(), MAX_JOBS);
    }
}
