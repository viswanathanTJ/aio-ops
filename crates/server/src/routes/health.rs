use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use crate::{AgentStatus, AppState, VERSION};

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    /// Always `ok` while the server answers.
    pub status: String,
    /// Server version.
    pub version: String,
    /// Whether the privileged agent is reachable.
    pub agent: AgentStatus,
}

/// Liveness plus agent status.
#[utoipa::path(
    get,
    path = "/api/health",
    responses((status = 200, description = "Server is up", body = HealthResponse))
)]
pub(crate) async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        version: VERSION.to_owned(),
        agent: state.agent.status(),
    })
}
