use aio_ops_proto::{HostInfo, Op, OpResult};
use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use crate::extract::AuthSession;
use crate::{ApiError, AppState, ErrorBody};

/// Facts about the host, reported by the agent.
#[derive(Debug, Serialize, ToSchema)]
pub struct HostInfoResponse {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub uptime_s: u64,
}

impl From<HostInfo> for HostInfoResponse {
    fn from(h: HostInfo) -> Self {
        // Exhaustive destructure: a new HostInfo field must be handled here.
        let HostInfo {
            hostname,
            os,
            kernel,
            arch,
            uptime_s,
        } = h;
        Self {
            hostname,
            os,
            kernel,
            arch,
            uptime_s,
        }
    }
}

/// Host facts from the privileged agent.
#[utoipa::path(
    get,
    path = "/api/host",
    responses(
        (status = 200, description = "Host information", body = HostInfoResponse),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 503, description = "The agent is not available", body = ErrorBody),
    )
)]
pub(crate) async fn host(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Result<Json<HostInfoResponse>, ApiError> {
    match state.agent.call(Op::HostInfo).await? {
        OpResult::HostInfo(h) => Ok(Json(h.into())),
        other => {
            tracing::warn!(?other, "agent answered HostInfo with another result");
            Err(ApiError::agent_unavailable())
        }
    }
}
