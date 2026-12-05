//! Tamper-evident audit log: every row's hash is an HMAC-SHA256, under a local
//! key, over the previous hash plus the row's canonical JSON.

mod canonical;
mod chain;
mod key;

pub use canonical::canonical_json;
pub use chain::{ActorKind, Audit, AuditEntry, AuditError, AuditResult, VerifyReport};
pub use key::{KeyError, LocalKey};
