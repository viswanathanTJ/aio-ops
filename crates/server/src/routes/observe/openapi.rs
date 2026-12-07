// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's OpenAPI document (contracts §d.2), merged by `openapi_json()`.

use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(super::events::list_events),
    components(schemas(super::events::EventItem, super::events::EventsPage))
)]
pub(crate) struct ObserveApi;
