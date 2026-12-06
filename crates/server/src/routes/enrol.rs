//! Re-enrolment after a break-glass passkey reset. Every route needs a valid
//! `X-Enrol-Token`; without one the answer is the plain 404 of an unknown
//! route. Finishing issues new recovery codes but does not sign anyone in.

use aio_ops_audit::AuditResult;
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{enrol, passkeys, users};
use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::extract::{ApiJson, EnrolToken, ReqMeta};
use crate::flows::{self, PasskeyChallenge, PasskeyFinishBody, PasskeyView, RecoveryCodes};
use crate::util::{audit_in, commit, immediate, internal};
use crate::{ApiError, AppState, ErrorBody};

#[derive(Debug, Serialize, ToSchema)]
pub struct EnrolInfo {
    pub username: String,
    /// The passkeys registered through this link so far.
    pub passkeys: Vec<PasskeyView>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EnrolPasskeys {
    pub passkeys: Vec<PasskeyView>,
}

async fn conn(
    state: &AppState,
) -> Result<aio_ops_db::sqlx::pool::PoolConnection<aio_ops_db::sqlx::Sqlite>, ApiError> {
    state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))
}

async fn user_for(state: &AppState, token: &EnrolToken) -> Result<aio_ops_auth::User, ApiError> {
    let mut c = conn(state).await?;
    users::by_id(&mut c, &token.user_id)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// Who is enrolling and which passkeys they have added so far.
#[utoipa::path(
    get,
    path = "/api/enrol/info",
    responses(
        (status = 200, description = "The user and their passkeys", body = EnrolInfo),
        (status = 404, description = "The link is wrong, used or expired", body = ErrorBody),
    )
)]
pub(crate) async fn enrol_info(
    State(state): State<AppState>,
    token: EnrolToken,
) -> Result<Json<EnrolInfo>, ApiError> {
    let user = user_for(&state, &token).await?;
    let mut c = conn(&state).await?;
    let list = passkeys::list(&mut c, &user.id).await?;
    Ok(Json(EnrolInfo {
        username: user.username,
        passkeys: PasskeyView::all(&list)?,
    }))
}

/// Starts registering a passkey for the user the link belongs to.
#[utoipa::path(
    post,
    path = "/api/enrol/passkey/start",
    responses(
        (status = 200, description = "WebAuthn creation options", body = PasskeyChallenge),
        (status = 404, description = "The link is wrong, used or expired", body = ErrorBody),
    )
)]
pub(crate) async fn enrol_passkey_start(
    State(state): State<AppState>,
    token: EnrolToken,
) -> Result<Json<PasskeyChallenge>, ApiError> {
    let user = user_for(&state, &token).await?;
    Ok(Json(flows::passkey_register_start(&state, &user).await?))
}

/// Finishes registering a passkey for the user the link belongs to.
#[utoipa::path(
    post,
    path = "/api/enrol/passkey/finish",
    request_body = PasskeyFinishBody,
    responses(
        (status = 200, description = "The passkeys registered so far", body = EnrolPasskeys),
        (status = 401, description = "The browser's answer did not verify", body = ErrorBody),
        (status = 404, description = "The link is wrong, used or expired", body = ErrorBody),
    )
)]
pub(crate) async fn enrol_passkey_finish(
    State(state): State<AppState>,
    token: EnrolToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasskeyFinishBody>,
) -> Result<Json<EnrolPasskeys>, ApiError> {
    user_for(&state, &token).await?;
    // The challenge is consumed in a committed step of its own, before the
    // transaction: a rollback must not make it replayable.
    let verified = flows::passkey_register_verify(&state, &token.user_id, &body).await?;
    let mut tx = immediate(&state).await?;
    let added = flows::passkey_register_finish_in(
        &state,
        &mut tx,
        &token.user_id,
        verified,
        body.name.as_deref(),
    )
    .await?;
    // The passkey signs in at once, before Finish spends the link, so it is
    // audited when it is added. Enrolment-link rows are anonymous: the link
    // is the credential, and the target is the user it belongs to (C18).
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "user.passkey_enrolled",
            None,
            &meta,
            Some(token.user_id.clone()),
            serde_json::json!({
                "via": "enrolment_link",
                "link_id": token.link_id,
                "passkey_id": added.id,
            }),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    let mut c = conn(&state).await?;
    let list = passkeys::list(&mut c, &token.user_id).await?;
    Ok(Json(EnrolPasskeys {
        passkeys: PasskeyView::all(&list)?,
    }))
}

/// Ends enrolment: needs at least one passkey, issues a fresh set of recovery
/// codes (shown once) and spends the link. It does not sign the user in.
#[utoipa::path(
    post,
    path = "/api/enrol/finish",
    responses(
        (status = 200, description = "The new recovery codes", body = RecoveryCodes),
        (status = 404, description = "The link is wrong, used or expired", body = ErrorBody),
        (status = 409, description = "No passkey added yet", body = ErrorBody),
    )
)]
pub(crate) async fn enrol_finish(
    State(state): State<AppState>,
    token: EnrolToken,
    meta: ReqMeta,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let user = user_for(&state, &token).await?;
    let now = now_unix(&*state.clock);
    // One IMMEDIATE transaction: the codes and the spent link commit together,
    // and a concurrent finisher gets the 404 of a used link.
    let mut tx = immediate(&state).await?;
    if passkeys::count(&mut tx, &user.id).await? == 0 {
        return Err(ApiError::conflict("Add a passkey first."));
    }
    if !enrol::complete(&mut tx, &token.link_id, now).await? {
        return Err(ApiError::not_found());
    }
    let codes = flows::recovery_new_set_in(&state, &mut tx, &user.id).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "user.passkeys_reenrolled",
            None,
            &meta,
            Some(user.id.clone()),
            serde_json::json!({ "via": "enrolment_link", "username": user.username }),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(codes))
}
