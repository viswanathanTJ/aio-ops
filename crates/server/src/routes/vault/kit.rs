// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `POST /api/vault/recovery-kit`: the first recovery kit (spec §5.3). A new
//! recovery key (RK) wraps the master and system keys in the `recovery` slot;
//! the kit text is its only copy and is shown once. Making a new kit is M3e.

use aio_ops_audit::AuditResult;
use aio_ops_auth::Role;
use aio_ops_auth::token::now_unix;
use aio_ops_secrets::SecretError;
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::keyring;
use aio_ops_vault::kit::encode_kit;
use aio_ops_vault::repo::meta::{self, MetaState};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

use super::dto::{RecoveryKit, errors};
use crate::audit_ctx;
use crate::extract::{ReqMeta, RequireSecrets, require_sudo_too};
use crate::util::{actor_still_owner, audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

const ACTION: &str = "vault.recovery_kit_generated";

/// Shown when a kit already exists.
pub(crate) const EXISTS_MESSAGE: &str = "Making a new kit arrives with Vault settings.";

/// 409: the first kit was already downloaded.
fn exists() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "recovery_kit_exists", EXISTS_MESSAGE)
}

/// Creates the recovery kit, once. Owner, sudo and a secrets step-up.
#[utoipa::path(
    post,
    operation_id = "vault_kit_generate",
    path = "/api/vault/recovery-kit",
    responses(
        (status = 200, description = "The recovery kit. Shown once; it is not stored", body = RecoveryKit,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `sudo_required`, `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 409, description = "`recovery_kit_exists` (already downloaded) or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn generate(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
) -> Result<(HeaderMap, Json<RecoveryKit>), ApiError> {
    let now = now_unix(&*state.clock);
    // The role first: a non-owner gets no pointless sudo prompt.
    if auth.user.role != Role::Owner {
        return Err(ApiError::forbidden("Only an owner can do this."));
    }
    require_sudo_too(&auth, now)?;
    let created_at = rfc3339(now)?;
    let store = &state.vault.store;
    let keys = store.keys().map_err(|e| match e {
        SecretError::Sealed => errors::vault_sealed(),
        SecretError::NotSetUp => errors::vault_not_set_up(),
        other => internal(other, "recovery kit: keys"),
    })?;

    let mut tx = immediate(&state).await?;
    // The store's state is only a fast path: two requests may both pass the
    // extractor, and only the first transaction finds the kit still missing.
    let row = meta::get(&mut tx)
        .await
        .map_err(|e| internal(e, "recovery kit: meta"))?
        .ok_or_else(errors::vault_not_set_up)?;
    if row.state != MetaState::NeedsRecoveryKit {
        return Err(exists());
    }
    if row.mk_id != keys.mk_id() || row.sk_id != keys.sk_id() {
        return Err(internal(
            "the loaded keys are not this vault's",
            "recovery kit: keys",
        ));
    }
    let rk = Key32::random();
    keyring::add_recovery(&mut tx, &keys, &rk, now, &format!("user:{}", auth.user.id))
        .await
        .map_err(|e| internal(e, "recovery kit: keyring"))?;
    actor_still_owner(&mut tx, &auth.user).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            ACTION,
            Some(&auth.user),
            &meta,
            None,
            serde_json::json!({ "slots": ["recovery"] }),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    store.mark_ready();

    let kit = encode_kit(&rk);
    drop(rk);
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((
        headers,
        Json(RecoveryKit {
            kit: kit.as_str().to_owned(),
            created_at,
        }),
    ))
}
