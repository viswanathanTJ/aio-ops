// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's routes (contracts §d.1), merged before the `/api` fallback.

mod destinations;
mod openapi;

use axum::Router;
use axum::routing::{get, patch, post};

use crate::AppState;

pub(crate) use openapi::BackupApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/backups/destinations",
            get(destinations::list).post(destinations::create),
        )
        .route(
            "/api/backups/destinations/{id}",
            patch(destinations::patch).delete(destinations::delete),
        )
        .route(
            "/api/backups/destinations/{id}/test",
            post(destinations::test),
        )
}
