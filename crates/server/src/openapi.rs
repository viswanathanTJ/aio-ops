use utoipa::OpenApi;

use crate::error::ErrorBody;
use crate::routes::{HealthResponse, HostInfoResponse};

#[derive(OpenApi)]
#[openapi(
    paths(crate::routes::health::health, crate::routes::host::host),
    components(schemas(HealthResponse, HostInfoResponse, ErrorBody, crate::AgentStatus))
)]
struct ApiDoc;

/// The OpenAPI document as pretty-printed JSON.
pub fn openapi_json() -> String {
    ApiDoc::openapi()
        .to_pretty_json()
        .expect("OpenAPI document serializes")
}
