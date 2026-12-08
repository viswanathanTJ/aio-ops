// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's startup hook and background tasks (contracts §d.4).

use std::path::Path;

use aio_ops_backup::socket::{self, SOCKET_PATH, WORKER_USER};
use tracing::{info, warn};

use crate::AppState;

/// Runs once before the listener binds: binds `backup.sock` and serves the
/// worker protocol on it. Never fails startup: without the worker user or
/// the socket, runs fail with `worker_unavailable`, and this is logged once.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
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

/// Starts the lane's background tasks. The socket's accept loop is started
/// by [`startup`].
pub fn spawn(_: &AppState) {}
