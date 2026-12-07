//! HTTP API, agent client and shared state for the AIO Ops web server.

// The crate's own tests reuse the integration-test harness, which names the
// crate `aio_ops_server`.
#[cfg(test)]
extern crate self as aio_ops_server;

mod agent_client;
mod audit_ctx;
pub mod cookies;
mod error;
pub mod extract;
mod flows;
mod headers;
pub mod middleware;
mod openapi;
pub mod retention;
mod routes;
mod run;
mod signals;
mod state;
pub mod state_ext;
pub mod tasks;
#[cfg(feature = "e2e-test-hooks")]
pub mod test_hooks;
mod util;

pub use agent_client::{AgentCallError, AgentClient, AgentStatus, Lane};
pub use error::{ApiError, ErrorBody};
pub use flows::EntryView;
pub use headers::{csp, security_headers};
pub use openapi::openapi_json;
pub use routes::{api_router, api_routes};
pub use run::{app_router, run};
pub use state::{AppState, CoreDeps};

/// Server version, shared by the whole workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
