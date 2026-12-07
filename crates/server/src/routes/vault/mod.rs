// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's routes (contracts §d.1), merged before the `/api` fallback.

pub(crate) mod dto;
mod import;
mod keys;
mod kit;
mod openapi;
mod projects;
mod status;
mod stepup;
mod system;
mod values;

use aio_ops_secrets::VaultState;
use axum::Router;
use axum::routing::{delete, get, post};

use crate::{ApiError, AppState};

pub(crate) use dto::errors;
pub(crate) use openapi::VaultApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/vault/status", get(status::status))
        .route("/api/vault/system", get(system::list))
        .route("/api/auth/secrets/start", post(stepup::start))
        .route("/api/auth/secrets/finish", post(stepup::finish))
        .route("/api/vault/recovery-kit", post(kit::generate))
        .route(
            "/api/vault/projects",
            get(projects::list).post(projects::create),
        )
        .route(
            "/api/vault/projects/{p}",
            get(projects::get)
                .patch(projects::update)
                .delete(projects::archive),
        )
        .route(
            "/api/vault/projects/{p}/environments",
            post(projects::add_environment),
        )
        .route(
            "/api/vault/projects/{p}/environments/{e}",
            delete(projects::remove_environment),
        )
        .route(
            "/api/vault/projects/{p}/keys",
            get(keys::list).post(keys::create),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}",
            axum::routing::patch(keys::update).delete(keys::delete),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/values/{env}",
            axum::routing::put(values::set).delete(values::remove),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/versions",
            get(values::versions),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/versions/{n}/restore",
            post(values::restore),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/reveal",
            post(values::reveal),
        )
        .route(
            "/api/vault/projects/{p}/import/preview",
            post(import::preview),
        )
        .route("/api/vault/projects/{p}/import/apply", post(import::apply))
}

/// The gate every project value write (Tasks 8-11) passes after its
/// extractor: 409 `recovery_kit_required` until the first recovery kit is
/// downloaded, 409 `vault_not_set_up`, 423 `vault_sealed`.
///
/// # Errors
/// As above; 500 when the state cannot be read.
pub(crate) async fn require_ready(state: &AppState) -> Result<(), ApiError> {
    let s = state
        .vault
        .store
        .effective_state()
        .await
        .map_err(|e| crate::util::internal(e, "cannot read the vault state"))?;
    ready(s)
}

/// [`require_ready`] for a known state.
fn ready(s: VaultState) -> Result<(), ApiError> {
    match s {
        VaultState::Unlocked => Ok(()),
        VaultState::NeedsRecoveryKit => Err(errors::recovery_kit_required()),
        VaultState::NotSetUp => Err(errors::vault_not_set_up()),
        VaultState::Sealed => Err(errors::vault_sealed()),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    use super::*;

    /// The status and code `ready` answers with, `None` when it passes.
    fn answer(s: VaultState) -> Option<(StatusCode, String)> {
        ready(s).err().map(|e| {
            let debug = format!("{e:?}");
            (e.into_response().status(), debug)
        })
    }

    #[test]
    fn ready_only_when_unlocked() {
        assert!(answer(VaultState::Unlocked).is_none());
        for (s, status, code) in [
            (
                VaultState::NeedsRecoveryKit,
                StatusCode::CONFLICT,
                "\"recovery_kit_required\"",
            ),
            (
                VaultState::NotSetUp,
                StatusCode::CONFLICT,
                "\"vault_not_set_up\"",
            ),
            (VaultState::Sealed, StatusCode::LOCKED, "\"vault_sealed\""),
        ] {
            let (got, debug) = answer(s).expect("refused");
            assert_eq!(got, status, "{s:?}");
            assert!(debug.contains(code), "{s:?}: {debug}");
        }
    }
}
