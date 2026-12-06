//! The privileged root agent: a Unix socket that only the server's uid (or
//! root) may use, answering a closed set of typed operations.

use std::path::PathBuf;

pub mod backup;
pub mod client;
pub mod ctx;
pub mod deploy;
mod framing;
pub mod handlers;
pub mod listener;
pub mod observe;
pub mod ratelimit;
pub mod rooted;
pub mod vault;

pub use ctx::{AgentCtx, AgentRoots};
pub use handlers::{Peer, handle};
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
    /// The `[agent]` table of the config: roots and protected containers.
    pub agent: aio_ops_core::AgentConfig,
    /// Top-level `allow_root_apps`: whether root process apps may be deployed.
    pub allow_root_apps: bool,
}
