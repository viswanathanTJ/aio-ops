// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's routes (contracts §d.1), merged before the `/api` fallback.

mod openapi;

use axum::Router;

use crate::AppState;

pub(crate) use openapi::BackupApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
}
