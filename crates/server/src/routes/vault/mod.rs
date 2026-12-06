// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's routes (contracts §d.1), merged before the `/api` fallback.

mod openapi;

use axum::Router;

use crate::AppState;

pub(crate) use openapi::VaultApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
}
