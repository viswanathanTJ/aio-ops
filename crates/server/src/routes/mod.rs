pub(crate) mod health;
pub(crate) mod host;

use axum::Router;
use axum::routing::{any, get};

use crate::{ApiError, AppState, security_headers};

pub(crate) use health::HealthResponse;
pub(crate) use host::HostInfoResponse;

async fn not_found() -> ApiError {
    ApiError::not_found()
}

/// All API routes under `/api` (including `/api` and `/api/` themselves) with
/// a JSON 404 for anything unknown, and no security headers. Used by
/// [`crate::app_router`], which layers the headers once over API and SPA.
pub fn api_routes(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health::health))
        .route("/api/host", get(host::host))
        .route("/api", any(not_found))
        .route("/api/", any(not_found))
        .route("/api/{*rest}", any(not_found))
        .with_state(state)
}

/// [`api_routes`] with the security headers (no inline-script hashes).
pub fn api_router(state: AppState) -> Router {
    let hsts = state.config.public_url.scheme() == "https";
    api_routes(state).layer(security_headers(&[], hsts))
}
