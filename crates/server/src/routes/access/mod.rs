// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The access lane's routes (contracts §d.1, §l A4), merged before the `/api`
//! fallback: sign-in (except sign-out, which stays with the session routes),
//! sudo, first-run setup and the IP allowlist. The handlers live in
//! `routes/{auth,sudo,setup,allowlist}.rs`.

mod openapi;

use axum::Router;
use axum::routing::{delete, get, post};

use super::{allowlist, auth, setup, sudo};
use crate::AppState;

pub(crate) use openapi::AccessApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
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
        .route("/api/allowlist", get(allowlist::list).post(allowlist::add))
        .route("/api/allowlist/{id}", delete(allowlist::remove))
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
}
