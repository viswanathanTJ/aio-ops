pub(crate) mod health;
pub(crate) mod host;
pub(crate) mod session;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::routing::{any, get, post};

use crate::middleware::{client_ip, csrf, rate_limit};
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
    let router = Router::new()
        .route("/api/health", get(health::health))
        .route("/api/host", get(host::host))
        .route("/api/session", get(session::session))
        .route("/api/auth/logout", post(session::logout))
        .route("/api", any(not_found))
        .route("/api/", any(not_found))
        .route("/api/{*rest}", any(not_found));
    #[cfg(feature = "e2e-test-hooks")]
    let router = router.merge(crate::test_hooks::routes());
    router.with_state(state)
}

/// The request layers shared by [`api_router`] and [`crate::app_router`],
/// outermost first: security headers, client IP, rate limit, CSRF, then the routes.
pub(crate) fn with_layers(router: Router, state: &AppState, script_hashes: &[String]) -> Router {
    let hsts = state.config.public_url.scheme() == "https";
    router
        .layer(from_fn_with_state(state.clone(), csrf))
        .layer(from_fn_with_state(state.clone(), rate_limit))
        .layer(from_fn_with_state(state.clone(), client_ip))
        .layer(security_headers(script_hashes, hsts))
}

/// [`api_routes`] with the security headers (no inline-script hashes).
pub fn api_router(state: AppState) -> Router {
    with_layers(api_routes(state.clone()), &state, &[])
}
