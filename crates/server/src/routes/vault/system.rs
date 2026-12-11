// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `GET /api/vault/system`: the credentials AIO Ops itself uses, by name only.

use aio_ops_auth::Role;
use aio_ops_vault::system_list;
use axum::Json;
use axum::extract::State;

use super::dto::SystemCredential;
use crate::extract::AuthSession;
use crate::util::{internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

#[utoipa::path(
    get,
    operation_id = "vault_system_list",
    path = "/api/vault/system",
    responses(
        (status = 200, description = "System credentials, without values", body = Vec<SystemCredential>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Viewers cannot list system credentials", body = ErrorBody),
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
) -> Result<Json<Vec<SystemCredential>>, ApiError> {
    if !matches!(auth.user.role, Role::Owner | Role::Operator) {
        return Err(ApiError::forbidden(
            "Only an owner or operator can see system credentials.",
        ));
    }
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "vault system: db"))?;
    let rows = system_list::list(&mut c)
        .await
        .map_err(|e| internal(e, "vault system: list"))?;
    rows.into_iter()
        .map(|r| {
            Ok(SystemCredential {
                updated_at: rfc3339(r.updated_at)?,
                owner_kind: r.owner_kind,
                owner_id: r.owner_id,
                field: r.field,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()
        .map(Json)
}
