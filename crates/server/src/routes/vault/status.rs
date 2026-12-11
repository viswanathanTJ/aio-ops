// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `GET /api/vault/status`.

use aio_ops_secrets::VaultState;
use aio_ops_vault::repo::meta;
use aio_ops_vault::system_list;
use axum::Json;
use axum::extract::State;

use super::dto::VaultStatus;
use crate::extract::AuthSession;
use crate::util::{internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// The API spelling of a state (`VaultState` serialises in PascalCase).
pub(crate) fn state_name(s: VaultState) -> &'static str {
    match s {
        VaultState::NotSetUp => "not_set_up",
        VaultState::NeedsRecoveryKit => "needs_recovery_kit",
        VaultState::Sealed => "sealed",
        VaultState::Unlocked => "unlocked",
    }
}

#[utoipa::path(
    get,
    operation_id = "vault_status",
    path = "/api/vault/status",
    responses(
        (status = 200, description = "The Vault's state", body = VaultStatus),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn status(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Result<Json<VaultStatus>, ApiError> {
    // The effective state: a keyring found before startup finished reads as
    // sealed (`starting`), never as not set up.
    let store = &state.vault.store;
    let vault_state = store
        .effective_state()
        .await
        .map_err(|e| internal(e, "vault status: state"))?;
    let sealed_reason = store
        .effective_sealed_reason()
        .await
        .map_err(|e| internal(e, "vault status: reason"))?
        .filter(|_| vault_state == VaultState::Sealed)
        .map(str::to_owned);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "vault status: db"))?;
    let row = meta::get(&mut c)
        .await
        .map_err(|e| internal(e, "vault status: meta"))?;
    let system_on_stub = system_list::any_on_stub(&mut c)
        .await
        .map_err(|e| internal(e, "vault status: stub"))?;
    let (mode, recovery_kit_at) = match row {
        Some(r) => (r.mode, r.recovery_kit_at.map(rfc3339).transpose()?),
        None => ("auto".to_owned(), None),
    };
    Ok(Json(VaultStatus {
        state: state_name(vault_state).to_owned(),
        mode,
        sealed_reason,
        recovery_kit_at,
        system_on_stub,
    }))
}
