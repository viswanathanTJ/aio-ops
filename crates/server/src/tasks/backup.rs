// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's startup hook and background tasks (contracts §d.4).

use std::path::Path;

use aio_ops_backup::run::{self, AGENT_DATA_DIR, TICK_EVERY};
use aio_ops_backup::socket::{self, SOCKET_PATH, WORKER_USER};
use tracing::{error, info, warn};

use crate::AppState;

/// Runs once before the listener binds: binds `backup.sock` and serves the
/// worker protocol on it. Never fails startup: without the worker user or
/// the socket, runs stay queued (backing off) and fail with
/// `agent_unavailable` after a day, and this is logged once.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
    // The agent binds the self copy and the local key from fixed paths
    // under /var/lib/aio-ops. Another data dir is not a reason to refuse to
    // start (the rest of the server works); self runs fail with
    // `data_dir_unsupported` instead, and this says why once.
    if !state.backup.run.data_dir_supported() {
        error!(
            data_dir = %state.config.data_dir.display(),
            expected = AGENT_DATA_DIR,
            "the self-backup needs data_dir = /var/lib/aio-ops; self backups are disabled"
        );
    }
    let identity = match socket::worker_identity() {
        Ok(Some(id)) => id,
        Ok(None) => {
            info!(
                user = WORKER_USER,
                "backup worker user or group missing; backups are unavailable"
            );
            return Ok(());
        }
        Err(e) => {
            warn!(user = WORKER_USER, error = %e, "cannot look up the backup worker user; backups are unavailable");
            return Ok(());
        }
    };
    match socket::bind(Path::new(SOCKET_PATH), identity.gid) {
        Ok(listener) => state.backup.serve_on(listener, identity.uid),
        Err(e) => {
            warn!(socket = SOCKET_PATH, error = %e, "cannot bind the backup worker socket; backups are unavailable");
        }
    }
    Ok(())
}

/// Starts the lane's background task: startup recovery of interrupted
/// runs, then the run tick every 30 s (the self plan's due check and the
/// oldest queued run, one at a time). The next tick is 30 s after the last
/// one ended, so a long run never causes a burst. The socket's accept loop
/// is started by [`startup`].
pub fn spawn(state: &AppState) {
    let ctx = state.backup.run.clone();
    tokio::spawn(async move {
        let n = run::recover(&ctx).await;
        if n > 0 {
            info!(
                runs = n,
                "backup runs interrupted by the restart marked failed"
            );
        }
        loop {
            run::tick(&ctx).await;
            tokio::time::sleep(TICK_EVERY).await;
        }
    });
}
