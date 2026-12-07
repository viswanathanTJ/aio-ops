//! Observation interfaces shared by every lane: the event sink, the event-kind
//! and built-in rule registries, and the read-only inventory view.
//!
//! Interface crate: it never depends on an implementation crate (contracts §a.0).
//! After the scaffold this crate is owned by M1 (observe); lane registry files
//! under `kinds/` and `rules/` stay owned by their lane.

pub mod inventory;
pub mod kinds;
pub mod rules;

pub use inventory::{
    ContainerDetail, ContainerInfo, CronJobInfo, Inventory, InventoryError, ListeningPort,
    MountInfo, MountKind, NullInventory, PortBinding, UnitInfo,
};

pub use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

/// Emits an observation. Infallible for callers: the sink logs its own failures.
/// `data` must already be redacted by the caller; the real sink also runs
/// `aio_ops_redact` over string values.
#[async_trait::async_trait]
pub trait EventSink: Send + Sync {
    async fn emit(
        &self,
        kind: &str,
        subject: &str,
        severity_hint: Severity,
        data: serde_json::Value,
    );
}

/// Stub until M1a: writes one `tracing::info!` line with target
/// `aio_ops::events`; stores nothing.
pub struct TracingEventSink;

#[async_trait::async_trait]
impl EventSink for TracingEventSink {
    async fn emit(
        &self,
        kind: &str,
        subject: &str,
        severity_hint: Severity,
        _data: serde_json::Value,
    ) {
        tracing::info!(target: "aio_ops::events", kind, subject, severity = severity_hint.as_str());
    }
}
