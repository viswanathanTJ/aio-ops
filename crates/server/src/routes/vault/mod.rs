// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's routes (contracts §d.1), merged before the `/api` fallback.

pub(crate) mod dto;
mod openapi;
mod status;
mod stepup;
mod system;

use axum::Router;
use axum::routing::{get, post};

use crate::AppState;

pub(crate) use dto::errors;
pub(crate) use openapi::VaultApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/vault/status", get(status::status))
        .route("/api/vault/system", get(system::list))
        .route("/api/auth/secrets/start", post(stepup::start))
        .route("/api/auth/secrets/finish", post(stepup::finish))
}
