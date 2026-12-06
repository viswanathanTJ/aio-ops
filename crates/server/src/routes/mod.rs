pub(crate) mod auth;
pub(crate) mod health;
pub(crate) mod host;
pub(crate) mod pages;
pub(crate) mod session;
pub(crate) mod setup;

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
        .route("/api/auth/passkey/start", post(auth::signin_passkey_start))
        .route(
            "/api/auth/passkey/finish",
            post(auth::signin_passkey_finish),
        )
        .route("/api/auth/password", post(auth::signin_password))
        .route("/api/auth/totp", post(auth::signin_totp))
        .route("/api/auth/recovery", post(auth::signin_recovery))
        .route("/api/setup/state", get(setup::get_state))
        .route("/api/setup/owner", post(setup::owner))
        .route("/api/setup/passkey/start", post(setup::passkey_start))
        .route("/api/setup/passkey/finish", post(setup::passkey_finish))
        .route(
            "/api/setup/recovery/generate",
            post(setup::recovery_generate),
        )
        .route("/api/setup/recovery/ack", post(setup::recovery_ack))
        .route(
            "/api/setup/recovery/kit-downloaded",
            post(setup::kit_downloaded),
        )
        .route("/api/setup/allowlist", post(setup::set_allowlist))
        .route("/api/setup/password", post(setup::set_password))
        .route("/api/setup/totp/start", post(setup::totp_start))
        .route("/api/setup/totp/confirm", post(setup::totp_confirm))
        .route("/api/setup/finish", post(setup::finish))
        .route("/api", any(not_found))
        .route("/api/", any(not_found))
        .route("/api/{*rest}", any(not_found));
    #[cfg(feature = "e2e-test-hooks")]
    let router = router.merge(crate::test_hooks::routes());
    router
        .with_state(state.clone())
        .merge(pages::page_routes(state))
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
