// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's state extension (contracts §d.3): the worker nonce
//! registry and the specs waiting for their worker, shared by the
//! `backup.sock` server and the run executor, the [`AgentPort`] the
//! backup crate drives the agent through, and the executor's [`RunCtx`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aio_ops_backup::agent::{AgentFailure, AgentPort, BoxFuture};
use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::run::{AGENT_DATA_DIR, RunCtx};
use aio_ops_backup::socket::{self, ServeOptions, WorkerJobs};
use aio_ops_hub::Hub;
use aio_ops_proto::backup::{BackupOp, BackupResult};
use aio_ops_proto::{Op, OpResult};
use tokio::net::UnixListener;

use crate::agent_client::{AgentCallError, AgentClient};
use crate::state::CoreDeps;

/// [`AgentPort`] over the server's agent client: `Op::Backup` in,
/// `OpResult::Backup` out. Agent errors pass through as they are, so the
/// caller can tell `Busy` and `Refused` apart; anything else is
/// `Unavailable`.
#[derive(Clone)]
pub struct AgentAdapter(pub Arc<AgentClient>);

impl AgentPort for AgentAdapter {
    fn call(&self, op: BackupOp) -> BoxFuture<'_, Result<BackupResult, AgentFailure>> {
        Box::pin(async move {
            match self.0.call(Op::Backup(op)).await {
                Ok(OpResult::Backup(r)) => Ok(r),
                Ok(_) => Err(AgentFailure::Unavailable(
                    "the agent answered a backup op with another group".to_owned(),
                )),
                Err(AgentCallError::Agent(e)) => Err(AgentFailure::Agent(e)),
                Err(e) => Err(AgentFailure::Unavailable(e.to_string())),
            }
        })
    }
}

/// The lane's concrete handles, built by [`install`] and handed to [`BackupExt::new`].
pub struct Installed {
    nonces: Arc<NonceRegistry>,
    jobs: Arc<WorkerJobs>,
}

/// Builds the lane's implementations. Sync, and sets no hub slot.
pub fn install(_hub: &Arc<Hub>, core: &CoreDeps) -> anyhow::Result<Installed> {
    Ok(Installed {
        nonces: Arc::new(NonceRegistry::new(core.clock.clone())),
        jobs: Arc::new(WorkerJobs::new()),
    })
}

/// What the lane's handlers reach through `AppState`.
pub struct BackupExt {
    /// One-time worker nonces (register before `WorkerStart`).
    pub nonces: Arc<NonceRegistry>,
    /// Job specs offered to the worker that presents the job's nonce.
    pub jobs: Arc<WorkerJobs>,
    /// The agent, for the backup crate's job driver.
    pub agent: Arc<dyn AgentPort>,
    /// What the run executor and the 30 s tick run on.
    pub run: Arc<RunCtx>,
    worker_available: Arc<AtomicBool>,
}

impl BackupExt {
    pub fn new(core: &CoreDeps, hub: &Arc<Hub>, installed: Installed) -> anyhow::Result<Self> {
        let agent: Arc<dyn AgentPort> = Arc::new(AgentAdapter(core.agent.clone()));
        let worker_available = Arc::new(AtomicBool::new(false));
        let run = RunCtx::new(
            core.db.clone(),
            agent.clone(),
            hub.clone(),
            installed.nonces.clone(),
            installed.jobs.clone(),
            core.clock.clone(),
            core.config.data_dir.clone(),
            AGENT_DATA_DIR.into(),
        )
        .with_worker_flag(worker_available.clone());
        Ok(Self {
            nonces: installed.nonces,
            jobs: installed.jobs,
            agent,
            run: Arc::new(run),
            worker_available,
        })
    }

    /// Serves the worker protocol on `listener` (bound with
    /// [`socket::bind`]) on a background task; only `worker_uid` may talk
    /// on it. Startup calls it on `/run/aio-ops-server/backup.sock`; tests
    /// call it on a temp path. Must run inside a tokio runtime.
    pub fn serve_on(&self, listener: UnixListener, worker_uid: u32) {
        tokio::spawn(socket::serve(
            listener,
            self.nonces.clone(),
            self.jobs.clone(),
            ServeOptions::new(worker_uid),
        ));
        self.worker_available.store(true, Ordering::Release);
    }

    /// Whether a worker can reach the server. When false, runs stay queued
    /// (backing off) and fail with `agent_unavailable` after a day.
    #[must_use]
    pub fn worker_available(&self) -> bool {
        self.worker_available.load(Ordering::Acquire)
    }
}
