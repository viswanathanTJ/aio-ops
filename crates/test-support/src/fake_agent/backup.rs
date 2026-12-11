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
//!
//! In every scenario `WorkerStart` is first checked as the real agent checks
//! it without a filesystem (a 32-byte nonce, `include_local_key` only with a
//! `SelfData` source, a backup with sources and a probe without), answering
//! `BadRequest` with the agent's message. An accepted start hands its nonce
//! to [`crate::fake_worker`], so `FakeWorker::for_job` can present it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, JobState, Source, WorkerKind, WorkerStart,
};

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

/// The real agent's filesystem-free `WorkerStart` checks, in its order and
/// with its messages (agent `backup::validate`), minus the ULID and root
/// checks (scenario tests use short ids).
fn validate_start(start: &WorkerStart) -> Result<(), AgentError> {
    if start.nonce.expose().len() != 32 {
        return Err(AgentError::BadRequest("nonce must be 32 bytes".to_owned()));
    }
    let mut self_data = false;
    for s in &start.sources {
        if let Source::SelfData { job_id } = s {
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

/// Answer one `Backup` op as the named scenario says (`"default"` when none is set).
pub fn handle(op: BackupOp, scenario_name: &str) -> Result<BackupResult, AgentError> {
    let s = scenario(scenario_name)?;
    match op {
        BackupOp::BackupRoots => Ok(BackupResult::Roots {
            backup_roots: strings(BACKUP_ROOTS),
            local_repo_roots: strings(&["/var/backups/aio-ops"]),
            deny: strings(DENY),
        }),
        BackupOp::WorkerStart(start) => {
            validate_start(&start)?;
            match s {
                Scenario::Busy => Err(AgentError::Busy),
                _ => {
                    crate::fake_worker::record_nonce(&start.job_id, &start.nonce);
                    Ok(BackupResult::Started {
                        job_id: start.job_id,
                    })
                }
            }
        }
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
    fn worker_start_checked_like_the_agent() {
        let with = |f: &dyn Fn(&mut WorkerStart)| {
            let BackupOp::WorkerStart(mut w) = start("JV") else {
                unreachable!()
            };
            f(&mut w);
            handle(BackupOp::WorkerStart(w), "ok")
        };
        let bad = |r: Result<BackupResult, AgentError>, msg: &str| {
            assert_eq!(r.unwrap_err(), AgentError::BadRequest(msg.to_owned()));
        };
        let path = || {
            Source::Path(aio_ops_proto::rooted::RootedPath {
                root_id: 0,
                rel: "app".into(),
            })
        };
        bad(
            with(&|w| w.nonce = SecretBytes::from(vec![1u8; 31])),
            "nonce must be 32 bytes",
        );
        bad(
            with(&|w| w.sources = vec![path()]),
            "a probe takes no sources",
        );
        bad(
            with(&|w| w.kind = WorkerKind::Backup),
            "a backup needs at least one source",
        );
        bad(
            with(&|w| {
                w.kind = WorkerKind::Backup;
                w.sources = vec![path()];
                w.include_local_key = true;
            }),
            "include_local_key needs a SelfData source",
        );
        bad(
            with(&|w| {
                w.kind = WorkerKind::Backup;
                w.sources = vec![self_data("JX")];
            }),
            "a SelfData source must name the job itself",
        );
        // Validation comes before Busy, as in the agent.
        let BackupOp::WorkerStart(mut w) = start("JW") else {
            unreachable!()
        };
        w.kind = WorkerKind::Backup;
        assert!(matches!(
            handle(BackupOp::WorkerStart(w), "busy"),
            Err(AgentError::BadRequest(_))
        ));
        assert!(
            with(&|w| {
                w.kind = WorkerKind::Backup;
                w.sources = vec![self_data("JV")];
                w.include_local_key = true;
            })
            .is_ok()
        );
    }

    fn self_data(job_id: &str) -> Source {
        Source::SelfData {
            job_id: job_id.into(),
        }
    }

    #[test]
    fn accepted_start_hands_the_nonce_to_the_fake_worker() {
        assert!(handle(start("JN"), "ok").is_ok());
        let n = crate::fake_worker::take_nonce("JN").unwrap();
        assert_eq!(n.expose(), &[7u8; 32]);
        assert!(handle(start("JB"), "busy").is_err());
        assert!(crate::fake_worker::take_nonce("JB").is_none());
    }

    #[test]
    fn unknown_scenario_errors() {
        assert!(matches!(
            handle(BackupOp::BackupRoots, "nope").unwrap_err(),
            AgentError::Internal(_)
        ));
    }
}
