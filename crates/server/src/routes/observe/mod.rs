// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's routes (contracts §d.1), merged before the `/api` fallback.

pub(crate) mod events;
pub(crate) mod metrics;
mod openapi;
pub(crate) mod settings;

use axum::Router;
use axum::routing::get;

use crate::AppState;

pub(crate) use openapi::ObserveApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/events", get(events::list_events))
        .route("/api/metrics/summary", get(metrics::summary))
        .route("/api/metrics/series", get(metrics::series))
        .route("/api/metrics/top", get(metrics::top))
        .route("/api/metrics/disks", get(metrics::disks))
        .route(
            "/api/settings/metrics",
            get(settings::get_metrics).put(settings::put_metrics),
        )
}
