//! Restic-format backup engine for AIO Ops: `rustic_core` over our own
//! opendal backend. Runs only in the backup worker.

mod backend;
mod config;
mod engine;
mod error;
mod keep;
mod lock;
pub mod restore;
mod rustic;
mod ssh;

pub use backend::{backend, operator};
pub use config::DestinationConfig;
pub use engine::{
    KEEP_FOREVER_TAG, KeepPolicy, Progress, RepoEngine, RepoHandle, SnapshotInfo, SnapshotOutcome,
    SnapshotRequest,
};
pub use error::{EngineError, redact};
pub use rustic::RusticEngine;
pub use ssh::{SshEnv, ssh_cleanup, ssh_env};
