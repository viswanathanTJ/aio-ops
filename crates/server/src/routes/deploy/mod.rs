// Owned by M2 deploy (contracts §h). Other lanes: do not edit.
//! The deploy lane's routes (contracts §d.1), merged before the `/api` fallback.

mod openapi;

use axum::Router;

use crate::AppState;

pub(crate) use openapi::DeployApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
}
