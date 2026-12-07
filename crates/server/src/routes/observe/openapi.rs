// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's OpenAPI document (contracts §d.2), merged by `openapi_json()`.

use utoipa::OpenApi;

use super::{events, metrics, settings};

#[derive(OpenApi)]
#[openapi(
    paths(
        events::list_events,
        metrics::summary,
        metrics::series,
        metrics::top,
        metrics::disks,
        settings::get_metrics,
        settings::put_metrics,
    ),
    components(schemas(
        events::EventItem,
        events::EventsPage,
        metrics::MetricsSummary,
        metrics::CpuTile,
        metrics::MemTile,
        metrics::DiskTile,
        metrics::NetTile,
        metrics::HostFactsView,
        metrics::SeriesResponse,
        metrics::SeriesOut,
        metrics::ResolutionName,
        metrics::TopResponse,
        metrics::TopItem,
        metrics::DiskView,
        settings::RetentionBody,
    ))
)]
pub(crate) struct ObserveApi;
