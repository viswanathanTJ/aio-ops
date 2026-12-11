// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! `aio-ops backup-worker` (hidden; ruling R1): the entry step (CPU pinning
//! and the re-exec with the ssh environment) runs before any thread exists,
//! then one job runs on its own tokio runtime.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aio_ops_backup_engine::RusticEngine;
use aio_ops_backup_worker::{CACHE_DIR, SOCKET_PATH, entry, run_worker};

/// Exit code when no job ran (as the worker's protocol errors).
const EXIT_PROTOCOL: u8 = 2;

pub(super) fn run(socket: Option<PathBuf>, affinity_set: bool) -> ExitCode {
    // stderr goes to the journal (the unit sets StandardError=journal).
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    // Affinity is per thread: pin and re-exec while single-threaded.
    if let Err(msg) = entry(affinity_set, Path::new(CACHE_DIR)) {
        tracing::error!("backup worker: {msg}");
        return ExitCode::from(EXIT_PROTOCOL);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "backup worker: cannot start the runtime");
            return ExitCode::from(EXIT_PROTOCOL);
        }
    };
    let socket = socket.unwrap_or_else(|| PathBuf::from(SOCKET_PATH));
    // `tokio::io::stdin` needs tokio's `io-std`, which the worker crate
    // enables.
    let code = rt.block_on(run_worker(tokio::io::stdin(), &socket, &RusticEngine));
    // Do not wait on an idle stdin reader thread.
    rt.shutdown_timeout(Duration::from_secs(1));
    code
}
