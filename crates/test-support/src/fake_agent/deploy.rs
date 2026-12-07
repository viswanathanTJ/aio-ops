// Owned by M2 (contracts §h). Other lanes: do not edit.
//! Scenario-driven answers for the `Deploy` op group. Empty in the scaffold: the
//! lane adds an arm per op it adds to `aio_ops_proto::deploy`.

use aio_ops_proto::AgentError;
use aio_ops_proto::deploy::{DeployOp, DeployResult};

/// Answer one `Deploy` op as the named scenario says (`"default"` when none is set).
pub fn handle(op: DeployOp, _scenario: &str) -> Result<DeployResult, AgentError> {
    match op {}
}
