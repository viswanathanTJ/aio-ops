//! The sandboxed backup worker (spec M4 §6.1 step 3).
//!
//! The agent starts `aio-ops backup-worker` in a transient systemd unit with
//! a one-time nonce on stdin. [`entry`] runs first, before any tokio runtime
//! exists: it pins the process to at most 4 CPUs and re-execs once with the
//! ssh environment SFTP needs (ruling R-CPU). [`run_worker`] then reads the
//! nonce, fetches the job from the server's `backup.sock`, writes one
//! snapshot per destination through the engine and reports each result.

mod entry;
mod run;
#[cfg(feature = "m4-sandbox-test")]
pub mod sandbox_test;

pub use entry::{AFFINITY_SET_FLAG, EntryAction, MAX_CPUS, SELF_EXE, decide, entry, self_command};
pub use run::{WorkerExit, run_worker, run_worker_with};

/// The worker's cache dir (repository cache and per-job ssh dirs). Must equal
/// the agent's `backup::unit_spec::CACHE_DIR`, which the unit binds
/// read-write; it is short so the ssh control-socket paths fit.
pub const CACHE_DIR: &str = "/var/cache/aio-ops/backup";

/// The server's socket in production.
pub use aio_ops_backup::socket::SOCKET_PATH;
