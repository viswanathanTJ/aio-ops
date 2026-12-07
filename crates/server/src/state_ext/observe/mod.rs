// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's state extension (contracts §d.3): the metrics handle
//! and the collector ticks that `tasks::observe` schedules.

pub mod events;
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

/// Builds the lane's implementations and registers them in the hub: the
/// events sink. Opening `metrics.db` is async, so it happens in
/// `tasks::observe::startup`.
pub fn install(hub: &Arc<Hub>, core: &CoreDeps) -> anyhow::Result<Installed> {
    hub.set_events(Arc::new(events::DbEventSink::new(
        core.db.clone(),
        core.clock.clone(),
    )))
    .map_err(|_| anyhow::anyhow!("events slot already set"))?;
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
