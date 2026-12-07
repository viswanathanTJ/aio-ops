// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's routes (contracts §d.1), merged before the `/api` fallback.

mod openapi;

use axum::Router;

use crate::AppState;

pub(crate) use openapi::ObserveApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
}
