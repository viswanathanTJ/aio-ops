// Owned by M2 deploy (contracts §h). Other lanes: do not edit.
//! Agent side of the `Deploy` op group. Empty in the scaffold: the lane adds its
//! ops here and keeps its own state in [`State`].

use aio_ops_proto::AgentError;
use aio_ops_proto::deploy::{DeployOp, DeployResult};

use crate::ctx::{AgentCtx, AgentRoots};
use crate::handlers::Peer;

/// Per-lane agent state, built once at startup.
#[derive(Debug)]
pub struct State;

impl State {
    pub fn new(_roots: &AgentRoots) -> Self {
        Self
    }
}

pub async fn handle(
    _ctx: &AgentCtx,
    _peer: &Peer,
    op: DeployOp,
) -> Result<DeployResult, AgentError> {
    match op {}
}
