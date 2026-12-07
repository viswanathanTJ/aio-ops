// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's state extension (contracts §d.3): the metrics handle
//! and the collector ticks that `tasks::observe` schedules.

pub mod metrics;
pub mod ticks;

use std::sync::Arc;

use aio_ops_hub::Hub;

use crate::state::CoreDeps;

pub use metrics::MetricsHandle;

/// The lane's concrete handles, built by [`install`] and handed to [`ObserveExt::new`].
pub struct Installed {
    metrics: Arc<MetricsHandle>,
}

/// Builds the lane's implementations and registers them in the hub. Sets no
/// slot yet: the events sink arrives with the event store. Opening
/// `metrics.db` is async, so it happens in `tasks::observe::startup`.
pub fn install(_hub: &Arc<Hub>, _core: &CoreDeps) -> anyhow::Result<Installed> {
    Ok(Installed {
        metrics: Arc::new(MetricsHandle::new()),
    })
}

/// What the lane's handlers reach through `AppState`.
pub struct ObserveExt {
    pub metrics: Arc<MetricsHandle>,
}

impl ObserveExt {
    pub fn new(_core: &CoreDeps, _hub: &Arc<Hub>, installed: Installed) -> anyhow::Result<Self> {
        Ok(Self {
            metrics: installed.metrics,
        })
    }
}
