use utoipa::OpenApi;

use crate::error::ErrorBody;
use crate::routes::{HealthResponse, HostInfoResponse};

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::routes::health::health,
        crate::routes::host::host,
        crate::routes::session::session,
        crate::routes::session::logout
    ),
    components(schemas(
        HealthResponse,
        HostInfoResponse,
        ErrorBody,
        crate::AgentStatus,
        crate::routes::session::SessionInfo,
        crate::routes::session::UserSummary,
        crate::routes::session::SignedIn
    ))
)]
struct ApiDoc;

/// The OpenAPI document as pretty-printed JSON.
pub fn openapi_json() -> String {
    ApiDoc::openapi()
        .to_pretty_json()
        .expect("OpenAPI document serializes")
}
