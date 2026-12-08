// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's state extension (contracts §d.3): the worker nonce
//! registry and the specs waiting for their worker, shared by the
//! `backup.sock` server and the run executor.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket::{self, ServeOptions, WorkerJobs};
use aio_ops_hub::Hub;
use tokio::net::UnixListener;

use crate::state::CoreDeps;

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
    worker_available: AtomicBool,
}

impl BackupExt {
    pub fn new(_core: &CoreDeps, _hub: &Arc<Hub>, installed: Installed) -> anyhow::Result<Self> {
        Ok(Self {
            nonces: installed.nonces,
            jobs: installed.jobs,
            worker_available: AtomicBool::new(false),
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

    /// Whether a worker can reach the server. When false, runs fail with
    /// `worker_unavailable`.
    #[must_use]
    pub fn worker_available(&self) -> bool {
        self.worker_available.load(Ordering::Acquire)
    }
}
