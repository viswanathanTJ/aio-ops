// Owned by M4 (contracts §h). Other lanes: do not edit.
//! Scenario-driven answers for the `Backup` op group. Empty in the scaffold: the
//! lane adds an arm per op it adds to `aio_ops_proto::backup`.

use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{BackupOp, BackupResult};

/// Answer one `Backup` op as the named scenario says (`"default"` when none is set).
pub fn handle(op: BackupOp, _scenario: &str) -> Result<BackupResult, AgentError> {
    match op {}
}
