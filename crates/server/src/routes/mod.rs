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

/// All API routes under `/api`, with a JSON 404 for unknown `/api/*` paths
/// and the security headers on every response.
pub fn api_router(state: AppState) -> Router {
    let hsts = state.config.public_url.scheme() == "https";
    Router::new()
        .route("/api/health", get(health::health))
        .route("/api/host", get(host::host))
        .route("/api/{*rest}", any(not_found))
        .layer(security_headers(&[], hsts))
        .with_state(state)
}
