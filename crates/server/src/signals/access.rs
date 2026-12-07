// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The access lane's step-up network hook (contracts §l A6).

use axum::http::request::Parts;

use crate::ApiError;

/// Whether the request's network may perform a step-up action. The frozen
/// wrapper `signals::stepup_allowed` calls it, and `RequireSudo`,
/// `RequireSecrets` and `RequireSecretsIfVault` call the wrapper **first**,
/// before any other check, and return its error unchanged. The scaffold
/// allows every request; M0d-3 reads the gate's `IpStanding` request
/// extension here. Lanes never check networks themselves.
///
/// It must be idempotent and must not log or emit events: it runs twice per
/// `RequireSecretsIfVault` request (once itself, once through `RequireSudo`).
pub(crate) fn stepup_allowed(parts: &Parts) -> Result<(), ApiError> {
    let _ = parts;
    Ok(())
}
