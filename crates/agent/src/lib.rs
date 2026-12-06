//! The privileged root agent: a Unix socket that only the server's uid (or
//! root) may use, answering a closed set of typed operations.

use std::path::PathBuf;

pub mod client;
mod framing;
pub mod handlers;
pub mod listener;

pub use handlers::handle;
pub use listener::{Limits, bind, peer_allowed, serve, serve_with};

/// Runtime settings of the agent.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Path of the listening socket.
    pub socket: PathBuf,
    /// The only non-root uid allowed to connect.
    pub allowed_uid: u32,
    /// Group that owns the socket file; `None` leaves ownership untouched.
    pub socket_gid: Option<u32>,
}
