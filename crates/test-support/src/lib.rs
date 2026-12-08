//! Test support for AIO Ops (contracts §g.4). A dev-dependency only: it is
//! never in the release graph (`scripts/check-crate-layers.sh` asserts it).
//!
//! Scaffold-owned and frozen. Lanes edit only their own
//! `fake_agent/<lane>.rs` file.

pub mod fake_agent;
pub mod fake_worker;

pub use fake_agent::{FakeAgent, FakeAgentHandle};
