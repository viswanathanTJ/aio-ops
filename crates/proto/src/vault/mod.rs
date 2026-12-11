// Owned by M3 (contracts §h). Other lanes: do not edit.
//! `Vault` op group. Empty in the scaffold: the lane adds variants and bumps
//! its own [`REV`] once per PR that changes an op or result.

use serde::{Deserialize, Serialize};

pub mod dotenv;

/// Lane revision, summed into `PROTOCOL_VERSION`.
pub const REV: u32 = 0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum VaultOp {}

impl VaultOp {
    /// Whether running the op twice has the same effect as running it once.
    #[must_use]
    pub fn is_idempotent(&self) -> bool {
        match *self {}
    }

    /// Stable op name for the agent journal, qualified with the group
    /// (for example `Vault.SomeOp`), so `Op::name` can return it unchanged.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match *self {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result")]
pub enum VaultResult {}
