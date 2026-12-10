//! The agent as this crate sees it.
//!
//! `aio-ops-server` owns the agent client, and this crate cannot depend on
//! the server (the server depends on it), so the server implements
//! [`AgentPort`] over its client and hands it in.

use std::future::Future;
use std::pin::Pin;

use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{BackupOp, BackupResult};

/// A boxed, sendable future (the trait must be object safe).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a backup op got no result.
#[derive(Debug, thiserror::Error)]
pub enum AgentFailure {
    /// The agent answered with an error (`Busy`, `Refused`, `BadRequest`, ...).
    #[error("the agent answered an error: {0}")]
    Agent(AgentError),
    /// No answer: the socket is down, the call timed out or the reply was
    /// malformed. The text is for the log only.
    #[error("the agent is unavailable: {0}")]
    Unavailable(String),
}

/// Sends one `Backup` op to the privileged agent.
pub trait AgentPort: Send + Sync {
    fn call(&self, op: BackupOp) -> BoxFuture<'_, Result<BackupResult, AgentFailure>>;
}
