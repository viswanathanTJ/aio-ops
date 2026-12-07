//! Restic-format backup engine for AIO Ops: `rustic_core` over our own
//! opendal backend. Runs only in the backup worker.

mod backend;
mod config;
mod error;
pub mod restore;
mod ssh;

pub use backend::{backend, operator};
pub use config::DestinationConfig;
pub use error::{EngineError, redact};
pub use ssh::{SshEnv, ssh_cleanup, ssh_env};
