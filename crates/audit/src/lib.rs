//! Tamper-evident audit log: every row's hash is an HMAC-SHA256, under a local
//! key, over the previous hash plus the row's canonical JSON.

mod canonical;
mod chain;
pub mod export;
mod key;
mod prune;
mod query;

pub use canonical::canonical_json;
pub use chain::{
    ActorKind, Audit, AuditEntry, AuditError, AuditResult, StoredEntry, VerifyReport, normalize_ts,
};
pub use key::{KeyError, LocalKey};
pub use prune::{NO_DELETE_TRIGGER_SQL, PruneReport};
pub use query::{AuditFilter, Page};
