// Owned by M3 (contracts §h). Other lanes: do not edit.
//! Scenario-driven answers for the `Vault` op group. Empty in the scaffold: the
//! lane adds an arm per op it adds to `aio_ops_proto::vault`.

use aio_ops_proto::AgentError;
use aio_ops_proto::vault::{VaultOp, VaultResult};

/// Answer one `Vault` op as the named scenario says (`"default"` when none is set).
pub fn handle(op: VaultOp, _scenario: &str) -> Result<VaultResult, AgentError> {
    match op {}
}
