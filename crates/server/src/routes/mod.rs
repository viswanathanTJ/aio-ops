// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
pub(crate) mod allowlist;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod backup;
pub(crate) mod deploy;
pub(crate) mod enrol;
pub(crate) mod health;
pub(crate) mod host;
pub(crate) mod invite;
pub(crate) mod me;
pub(crate) mod observe;
pub(crate) mod pages;
pub(crate) mod session;
pub(crate) mod settings;
pub(crate) mod setup;
pub(crate) mod sudo;
pub(crate) mod users;
pub(crate) mod vault;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{any, delete, get, patch, post};

use crate::middleware::{allowlist_gate, client_ip, csrf, rate_limit};
use crate::{ApiError, AppState, security_headers};

pub(crate) use health::HealthResponse;
pub(crate) use host::HostInfoResponse;

/// The largest request body any route reads (2 MiB). Larger is 413.
pub(crate) const BODY_LIMIT: usize = 2 * 1024 * 1024;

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
        .route("/api/auth/sudo/start", post(sudo::sudo_start))
        .route("/api/auth/sudo/finish", post(sudo::sudo_finish))
        .route("/api/me", get(me::get_me))
        .route("/api/me/sessions", get(me::list_sessions))
        .route(
            "/api/me/sessions/{id}",
            axum::routing::delete(me::revoke_session),
        )
        .route("/api/me/passkeys", get(me::list_passkeys))
        .route("/api/me/passkeys/start", post(me::me_passkey_start))
        .route("/api/me/passkeys/finish", post(me::me_passkey_finish))
        .route(
            "/api/me/passkeys/{id}",
            patch(me::passkey_rename).delete(me::passkey_delete),
        )
        .route("/api/me/password", post(me::me_set_password))
        .route("/api/me/totp/start", post(me::me_totp_start))
        .route("/api/me/totp/confirm", post(me::me_totp_confirm))
        .route("/api/me/totp", axum::routing::delete(me::totp_delete))
        .route(
            "/api/me/recovery-codes/regenerate",
            post(me::regenerate_recovery),
        )
        .route("/api/allowlist", get(allowlist::list).post(allowlist::add))
        .route("/api/allowlist/{id}", delete(allowlist::remove))
        .route(
            "/api/settings/auth",
            get(settings::get_auth).put(settings::put_auth),
        )
        .route("/api/users", get(users::list_users))
        .route(
            "/api/users/{id}",
            patch(users::patch_user).delete(users::delete_user),
        )
        .route(
            "/api/users/{id}/sessions",
            get(users::list_user_sessions).delete(users::revoke_user_sessions),
        )
        .route(
            "/api/invites",
            get(users::list_invites).post(users::create_invite),
        )
        .route("/api/invites/{id}", delete(users::revoke_invite))
        .route("/api/audit", get(audit::list_audit))
        .route("/api/audit/verify", get(audit::verify_audit))
        .route("/api/audit/export", get(audit::export_audit))
        .route("/api/enrol/info", get(enrol::enrol_info))
        .route("/api/enrol/passkey/start", post(enrol::enrol_passkey_start))
        .route(
            "/api/enrol/passkey/finish",
            post(enrol::enrol_passkey_finish),
        )
        .route("/api/enrol/finish", post(enrol::enrol_finish))
        .route("/api/invite/info", get(invite::invite_info))
        .route("/api/invite/claim", post(invite::invite_claim))
        .route(
            "/api/invite/passkey/start",
            post(invite::invite_passkey_start),
        )
        .route(
            "/api/invite/passkey/finish",
            post(invite::invite_passkey_finish),
        )
        .route("/api/invite/password", post(invite::invite_set_password))
        .route("/api/invite/totp/start", post(invite::invite_totp_start))
        .route(
            "/api/invite/totp/confirm",
            post(invite::invite_totp_confirm),
        )
        .route("/api/invite/finish", post(invite::invite_finish))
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
        // Lane routers (contracts §d.1), before the fallback.
        .merge(observe::router())
        .merge(deploy::router())
        .merge(vault::router())
        .merge(backup::router())
        .route("/api", any(not_found))
        .route("/api/", any(not_found))
        .route("/api/{*rest}", any(not_found));
    #[cfg(feature = "e2e-test-hooks")]
    let router = router.merge(crate::test_hooks::routes());
    router
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(state.clone())
        .merge(pages::page_routes(state))
}

/// The request layers shared by [`api_router`] and [`crate::app_router`],
/// outermost first: security headers, client IP, allowlist, rate limit, CSRF, then the routes.
pub(crate) fn with_layers(router: Router, state: &AppState, script_hashes: &[String]) -> Router {
    let hsts = state.config.public_url.scheme() == "https";
    router
        .layer(from_fn_with_state(state.clone(), csrf))
        .layer(from_fn_with_state(state.clone(), rate_limit))
        .layer(from_fn_with_state(state.clone(), allowlist_gate))
        .layer(from_fn_with_state(state.clone(), client_ip))
        .layer(security_headers(script_hashes, hsts))
}

/// [`api_routes`] with the security headers (no inline-script hashes).
pub fn api_router(state: AppState) -> Router {
    with_layers(api_routes(state.clone()), &state, &[])
}
