// Owned by M4 (contracts §h). Other lanes: do not edit.
//! Scenario-driven answers for the `Backup` op group.
//!
//! Scenarios:
//! - `ok` (also `default`): every op succeeds; `WorkerStart` answers `Started`
//!   and `JobStatus` answers `Succeeded` with exit status 0.
//! - `busy`: `WorkerStart` answers `Busy`; the rest as `ok`.
//! - `worker_fails`: `WorkerStart` answers `Started`; `JobStatus` answers
//!   `Failed` with exit status 1 and a stderr tail.
//! - `job_running_then_succeeded`: the first `JobStatus` for a job id answers
//!   `Running`, every later one `Succeeded`. Counted per job id, so parallel
//!   tests with distinct ids do not interfere.
//!
//! Any other scenario name is an `Internal` error.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{BackupOp, BackupResult, JobPhase, JobState};

/// `JobStatus` calls seen per job id, for `job_running_then_succeeded`.
static POLLS: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);

const DENY: &[&str] = &[
    "/etc/aio-ops",
    "/var/lib/aio-ops",
    "/root",
    "/home/*/.ssh",
    "/proc",
    "/sys",
    "/dev",
    "/run/aio-ops-env",
    "/var/log/journal",
    "/run",
    "/etc/credstore",
    "/etc/credstore.encrypted",
    "/var/lib/docker",
];

const BACKUP_ROOTS: &[&str] = &[
    "/srv",
    "/opt",
    "/home",
    "/var/www",
    "/var/backups",
    "/etc/nginx",
    "/etc/letsencrypt",
    "/var/lib/docker/volumes",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Ok,
    Busy,
    WorkerFails,
    RunningThenSucceeded,
}

fn scenario(name: &str) -> Result<Scenario, AgentError> {
    match name {
        "ok" | "default" => Ok(Scenario::Ok),
        "busy" => Ok(Scenario::Busy),
        "worker_fails" => Ok(Scenario::WorkerFails),
        "job_running_then_succeeded" => Ok(Scenario::RunningThenSucceeded),
        other => Err(AgentError::Internal(format!(
            "unknown backup scenario {other:?}"
        ))),
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn job(job_id: String, state: JobPhase, exit_status: Option<i32>, stderr: &str) -> BackupResult {
    BackupResult::Job(JobState {
        job_id,
        state,
        exit_status,
        memory_peak_bytes: Some(64 << 20),
        stderr_tail: stderr.to_owned(),
    })
}

/// Count one poll of `job_id`; returns the number of earlier polls.
fn poll(job_id: &str) -> u32 {
    let mut g = POLLS.lock().unwrap_or_else(PoisonError::into_inner);
    let n = g
        .get_or_insert_with(HashMap::new)
        .entry(job_id.to_owned())
        .or_insert(0);
    let seen = *n;
    *n += 1;
    seen
}

/// Answer one `Backup` op as the named scenario says (`"default"` when none is set).
pub fn handle(op: BackupOp, scenario_name: &str) -> Result<BackupResult, AgentError> {
    let s = scenario(scenario_name)?;
    match op {
        BackupOp::BackupRoots => Ok(BackupResult::Roots {
            backup_roots: strings(BACKUP_ROOTS),
            local_repo_roots: strings(&["/var/backups/aio-ops"]),
            deny: strings(DENY),
        }),
        BackupOp::WorkerStart(start) => match s {
            Scenario::Busy => Err(AgentError::Busy),
            _ => Ok(BackupResult::Started {
                job_id: start.job_id,
            }),
        },
        BackupOp::JobStatus { job_id } => Ok(match s {
            Scenario::Ok | Scenario::Busy => job(job_id, JobPhase::Succeeded, Some(0), ""),
            Scenario::WorkerFails => job(job_id, JobPhase::Failed, Some(1), "worker failed"),
            Scenario::RunningThenSucceeded => {
                if poll(&job_id) == 0 {
                    job(job_id, JobPhase::Running, None, "")
                } else {
                    job(job_id, JobPhase::Succeeded, Some(0), "")
                }
            }
        }),
        BackupOp::JobCancel { .. }
        | BackupOp::StagingRemove { .. }
        | BackupOp::SelfCopyPrepare { .. } => Ok(BackupResult::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio_ops_proto::backup::{WorkerKind, WorkerStart};
    use aio_ops_proto::secret::SecretBytes;

    fn start(job_id: &str) -> BackupOp {
        BackupOp::WorkerStart(WorkerStart {
            job_id: job_id.into(),
            kind: WorkerKind::Probe,
            sources: vec![],
            local_repos: vec![],
            include_local_key: false,
            nonce: SecretBytes::from(vec![7u8; 32]),
        })
    }

    fn status(job_id: &str) -> BackupOp {
        BackupOp::JobStatus {
            job_id: job_id.into(),
        }
    }

    fn phase(r: Result<BackupResult, AgentError>) -> (JobPhase, Option<i32>) {
        match r.unwrap() {
            BackupResult::Job(j) => (j.state, j.exit_status),
            other => panic!("expected Job, got {other:?}"),
        }
    }

    #[test]
    fn ok_and_default_succeed() {
        for s in ["ok", "default"] {
            assert_eq!(
                handle(start("J1"), s).unwrap(),
                BackupResult::Started {
                    job_id: "J1".into()
                }
            );
            assert_eq!(
                phase(handle(status("J1"), s)),
                (JobPhase::Succeeded, Some(0))
            );
            assert!(matches!(
                handle(BackupOp::BackupRoots, s).unwrap(),
                BackupResult::Roots { .. }
            ));
            for op in [
                BackupOp::JobCancel {
                    job_id: "J1".into(),
                },
                BackupOp::StagingRemove {
                    job_id: "J1".into(),
                },
                BackupOp::SelfCopyPrepare {
                    job_id: "J1".into(),
                },
            ] {
                assert_eq!(handle(op, s).unwrap(), BackupResult::Done);
            }
        }
    }

    #[test]
    fn busy_refuses_worker_start() {
        assert_eq!(handle(start("J2"), "busy").unwrap_err(), AgentError::Busy);
        assert_eq!(
            phase(handle(status("J2"), "busy")),
            (JobPhase::Succeeded, Some(0))
        );
    }

    #[test]
    fn worker_fails_reports_failed() {
        assert!(handle(start("J3"), "worker_fails").is_ok());
        assert_eq!(
            phase(handle(status("J3"), "worker_fails")),
            (JobPhase::Failed, Some(1))
        );
    }

    #[test]
    fn running_then_succeeded_is_per_job() {
        let s = "job_running_then_succeeded";
        assert_eq!(phase(handle(status("JA"), s)), (JobPhase::Running, None));
        assert_eq!(phase(handle(status("JB"), s)), (JobPhase::Running, None));
        assert_eq!(
            phase(handle(status("JA"), s)),
            (JobPhase::Succeeded, Some(0))
        );
        assert_eq!(
            phase(handle(status("JA"), s)),
            (JobPhase::Succeeded, Some(0))
        );
    }

    #[test]
    fn unknown_scenario_errors() {
        assert!(matches!(
            handle(BackupOp::BackupRoots, "nope").unwrap_err(),
            AgentError::Internal(_)
        ));
    }
}
