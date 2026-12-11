// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! [`MetricsHandle`]: the store, the in-memory sampler and the collector
//! state shared by the ticks and the metrics routes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use aio_ops_metrics::collect::{HostCollector, Sample};
use aio_ops_metrics::proc::ProcRoot;
use aio_ops_metrics::proc::facts::HostFacts;
use aio_ops_metrics::retention::Retention;
use aio_ops_metrics::sampler::{FlushReport, Sampler};
use aio_ops_metrics::schedule::{GuardChange, ResourceGuard};
use aio_ops_metrics::{MetricsStore, StoreError};
use aio_ops_observe_api::Severity;
use aio_ops_proto::observe::DiskMount;
use serde_json::json;

use super::ticks::AgentDownWatch;
use crate::{ApiError, AppState};

/// The 503 for a request that needs `metrics.db` while it is not open.
pub fn metrics_unavailable() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "metrics_unavailable",
        "metrics are not available: metrics.db is not open",
    )
}

/// Metrics state for one process. Empty until `tasks::observe::startup`
/// opens `metrics.db`; until then the ticks do nothing and [`store`](Self::store)
/// is a quiet 503 `metrics_unavailable`.
pub struct MetricsHandle {
    store: OnceLock<MetricsStore>,
    sampler: tokio::sync::Mutex<Option<Sampler>>,
    retention: RwLock<Retention>,
    facts: RwLock<Option<HostFacts>>,
    /// The last successful `DiskUsage` answer.
    disks: RwLock<Vec<DiskMount>>,
    guard_active: AtomicBool,
    /// [`store`](Self::store) already logged that `metrics.db` is not open.
    warned_unavailable: AtomicBool,
    /// The last `DiskUsage` failed on a reachable agent (warn only on the
    /// success to failure transition).
    pub(super) disk_failing: AtomicBool,
    pub(super) root: ProcRoot,
    pub(super) collector: Mutex<HostCollector>,
    guard: Mutex<ResourceGuard>,
    /// `host_tick` calls so far; facts refresh on every 6th.
    pub(super) host_calls: AtomicU64,
    pub(super) agent_watch: Mutex<AgentDownWatch>,
    /// The newest hour rolled up by this process (in memory only).
    pub(super) last_rolled_hour: Mutex<Option<i64>>,
}

impl Default for MetricsHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsHandle {
    pub fn new() -> Self {
        let root = ProcRoot::default();
        Self {
            store: OnceLock::new(),
            sampler: tokio::sync::Mutex::new(None),
            retention: RwLock::new(Retention::default()),
            facts: RwLock::new(None),
            disks: RwLock::new(Vec::new()),
            guard_active: AtomicBool::new(false),
            warned_unavailable: AtomicBool::new(false),
            disk_failing: AtomicBool::new(false),
            collector: Mutex::new(HostCollector::new(root.clone())),
            root,
            guard: Mutex::new(ResourceGuard::new()),
            host_calls: AtomicU64::new(0),
            agent_watch: Mutex::new(AgentDownWatch::default()),
            last_rolled_hour: Mutex::new(None),
        }
    }

    /// Called once by `startup`. A second call keeps the first store.
    pub(crate) async fn init(&self, store: MetricsStore, retention: Retention) {
        self.set_retention(retention);
        if self.store.set(store.clone()).is_ok() {
            *self.sampler.lock().await = Some(Sampler::new(store));
        }
    }

    /// The open `metrics.db`. Before startup, or after it could not open
    /// the file, a 503 `metrics_unavailable`: an expected state (startup
    /// already logged the cause at error), so it warns once, not per call.
    pub fn store(&self) -> Result<&MetricsStore, ApiError> {
        self.store.get().ok_or_else(|| {
            if !self.warned_unavailable.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "metrics.db is not open; metrics routes answer 503 metrics_unavailable"
                );
            }
            metrics_unavailable()
        })
    }

    pub(super) fn store_opt(&self) -> Option<&MetricsStore> {
        self.store.get()
    }

    pub fn retention(&self) -> Retention {
        *self.retention.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores `r` clamped to the allowed ranges.
    pub fn set_retention(&self, r: Retention) {
        *self.retention.write().unwrap_or_else(|e| e.into_inner()) = r.clamped();
    }

    /// The newest sample of `key` held in memory. Never expires: callers
    /// check the age against the clock.
    pub async fn latest(&self, key: &str) -> Option<(i64, f32)> {
        self.sampler.lock().await.as_ref()?.latest(key)
    }

    /// Buffers `samples` taken at `ts`; written by the next flush. Dropped
    /// before startup.
    pub async fn record(&self, ts: i64, samples: Vec<Sample>) {
        if let Some(s) = self.sampler.lock().await.as_mut() {
            s.record(ts, samples);
        }
    }

    /// Flushes the sampler; `None` before startup.
    pub(super) async fn flush(&self, now: i64) -> Option<Result<FlushReport, StoreError>> {
        let mut g = self.sampler.lock().await;
        Some(g.as_mut()?.flush(now).await)
    }

    pub fn facts(&self) -> Option<HostFacts> {
        self.facts.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(super) fn set_facts(&self, f: HostFacts) {
        *self.facts.write().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// The mounts of the last successful `DiskUsage` call.
    pub fn disks(&self) -> Vec<DiskMount> {
        self.disks.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(super) fn set_disks(&self, d: Vec<DiskMount>) {
        *self.disks.write().unwrap_or_else(|e| e.into_inner()) = d;
    }

    /// Whether the resource guard has slowed host sampling down.
    pub fn guard_active(&self) -> bool {
        self.guard_active.load(Ordering::Relaxed)
    }

    /// Seconds between host samples: 10, or 30 while the guard is active.
    pub fn host_interval_s(&self) -> i64 {
        self.guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .interval_s()
    }

    /// Feeds the server's RSS to the resource guard. On a change the host
    /// collector's interval follows; an activation emits one
    /// `self.resource_guard` event.
    pub async fn observe_guard(&self, state: &AppState, now: i64, rss: u64) {
        let (change, interval) = {
            let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            (g.observe(now, rss), g.interval_s())
        };
        if change == GuardChange::None {
            return;
        }
        self.collector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_interval(interval);
        let active = change == GuardChange::Activated;
        self.guard_active.store(active, Ordering::Relaxed);
        if active {
            tracing::warn!(
                rss_bytes = rss,
                interval_s = interval,
                "resource guard active"
            );
            state
                .hub
                .events()
                .emit(
                    "self.resource_guard",
                    "aio-ops",
                    Severity::Warning,
                    json!({ "rss_bytes": rss, "interval_s": interval }),
                )
                .await;
        } else {
            tracing::info!(
                rss_bytes = rss,
                interval_s = interval,
                "resource guard released"
            );
        }
    }
}
