//! My account: the signed-in user's profile, sessions and sign-in methods.
//!
//! Every route here acts on the session's own user. The removal routes keep
//! the account able to sign in: a change that would leave no usable method
//! under the current sign-in settings is refused with 409 (P22).

use aio_ops_audit::AuditResult;
use aio_ops_auth::guards::{self, Factors};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{User, passkeys, password, recovery, second_factor, sessions, settings, users};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::cookies;
use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireSudo};
use crate::flows::{
    self, PasskeyChallenge, PasskeyFinishBody, PasskeyView, RecoveryCodes, TotpConfirmBody,
    TotpEnrolment,
};
use crate::routes::auth::guarded;
use crate::util::{Tx, audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// The signed-in user's account. Secrets never appear here.
#[derive(Debug, Serialize, ToSchema)]
pub struct Me {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    /// `owner`, `operator` or `viewer`.
    pub role: String,
    pub has_password: bool,
    pub totp_enabled: bool,
    pub passkeys: Vec<PasskeyView>,
    pub recovery_codes_left: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionView {
    pub id: String,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339.
    pub last_seen_at: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// `true` for the session making this request.
    pub current: bool,
}

impl SessionView {
    /// `current` marks the session making the request.
    pub(crate) fn of(s: sessions::Session, current: bool) -> Result<Self, ApiError> {
        Ok(Self {
            current,
            created_at: rfc3339(s.created_at)?,
            last_seen_at: rfc3339(s.last_seen_at)?,
            id: s.id,
            ip: s.ip,
            user_agent: s.user_agent,
        })
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasskeyRename {
    pub name: String,
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordChange {
    /// Required when the account already has a password.
    pub current_password: Option<String>,
    pub new_password: String,
}

async fn record(
    state: &AppState,
    tx: &mut Tx,
    action: &str,
    auth: &AuthSession,
    meta: &ReqMeta,
    target: Option<String>,
) -> Result<(), ApiError> {
    record_with(state, tx, action, auth, meta, target, serde_json::json!({})).await
}

async fn record_with(
    state: &AppState,
    tx: &mut Tx,
    action: &str,
    auth: &AuthSession,
    meta: &ReqMeta,
    target: Option<String>,
    summary: serde_json::Value,
) -> Result<(), ApiError> {
    audit_in(
        state,
        tx,
        audit_ctx::entry(
            action,
            Some(&auth.user),
            meta,
            target,
            summary,
            AuditResult::Ok,
        ),
    )
    .await
}

/// Signs out the user's other sessions and audits the credential change that
/// caused it (C16). Runs in the change's own transaction.
async fn record_credential_change(
    state: &AppState,
    tx: &mut Tx,
    action: &str,
    auth: &AuthSession,
    meta: &ReqMeta,
    target: Option<String>,
) -> Result<(), ApiError> {
    let now = now_unix(&*state.clock);
    let revoked = sessions::revoke_others(tx, &auth.user.id, &auth.session.id, now).await?;
    record_with(
        state,
        tx,
        action,
        auth,
        meta,
        target,
        serde_json::json!({ "other_sessions_revoked": revoked }),
    )
    .await
}

fn no_such(what: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("No such {what}."),
    )
}

/// The signed-in user's account.
#[utoipa::path(
    get,
    path = "/api/me",
    responses(
        (status = 200, description = "The account", body = Me),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn get_me(
    State(state): State<AppState>,
    auth: AuthSession,
) -> Result<Json<Me>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let list = passkeys::list(&mut c, &auth.user.id).await?;
    let recovery_codes_left = recovery::remaining(&mut c, &auth.user.id).await?;
    let User {
        id,
        username,
        display_name,
        email,
        role,
        has_password,
        totp_enabled,
        ..
    } = auth.user;
    Ok(Json(Me {
        id,
        username,
        display_name,
        email,
        role: role.as_str().to_owned(),
        has_password,
        totp_enabled,
        passkeys: PasskeyView::all(&list)?,
        recovery_codes_left,
    }))
}

/// The user's live sessions, newest first.
#[utoipa::path(
    get,
    path = "/api/me/sessions",
    responses(
        (status = 200, description = "Live sessions", body = Vec<SessionView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn list_sessions(
    State(state): State<AppState>,
    auth: AuthSession,
) -> Result<Json<Vec<SessionView>>, ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let live = sessions::list_for_user(&mut c, &auth.user.id, now).await?;
    live.into_iter()
        .map(|s| {
            let current = s.id == auth.session.id;
            SessionView::of(s, current)
        })
        .collect::<Result<Vec<_>, ApiError>>()
        .map(Json)
}

/// Signs one of the user's own sessions out.
#[utoipa::path(
    delete,
    path = "/api/me/sessions/{id}",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 204, description = "Session revoked"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 404, description = "Not one of your live sessions", body = ErrorBody),
    )
)]
pub(crate) async fn revoke_session(
    State(state): State<AppState>,
    auth: AuthSession,
    meta: ReqMeta,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    let live = sessions::list_for_user(&mut tx, &auth.user.id, now).await?;
    if !live.iter().any(|s| s.id == id) {
        return Err(no_such("session"));
    }
    sessions::revoke(&mut tx, &id, now).await?;
    record(
        &state,
        &mut tx,
        "session.revoked",
        &auth,
        &meta,
        Some(id.clone()),
    )
    .await?;
    commit(tx).await?;
    // Revoking the session in use is signing out: forget its cookie too.
    let jar = if id == auth.session.id {
        jar.add(cookies::removal())
    } else {
        jar
    };
    Ok((jar, StatusCode::NO_CONTENT))
}

/// The user's passkeys.
#[utoipa::path(
    get,
    path = "/api/me/passkeys",
    responses(
        (status = 200, description = "Passkeys", body = Vec<PasskeyView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn list_passkeys(
    State(state): State<AppState>,
    auth: AuthSession,
) -> Result<Json<Vec<PasskeyView>>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let list = passkeys::list(&mut c, &auth.user.id).await?;
    Ok(Json(PasskeyView::all(&list)?))
}

/// Starts registering another passkey.
#[utoipa::path(
    post,
    path = "/api/me/passkeys/start",
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 200, description = "WebAuthn creation options", body = PasskeyChallenge),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn me_passkey_start(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
) -> Result<Json<PasskeyChallenge>, ApiError> {
    Ok(Json(
        flows::passkey_register_start(&state, &auth.user).await?,
    ))
}

/// Finishes registering a passkey.
#[utoipa::path(
    post,
    path = "/api/me/passkeys/finish",
    request_body = PasskeyFinishBody,
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 200, description = "The new passkey", body = PasskeyView),
        (status = 401, description = "The browser's answer did not verify", body = ErrorBody),
    )
)]
pub(crate) async fn me_passkey_finish(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasskeyFinishBody>,
) -> Result<Json<PasskeyView>, ApiError> {
    // The challenge is consumed in a committed step of its own, before the
    // transaction: a rollback must not make it replayable.
    let verified = flows::passkey_register_verify(&state, &auth.user.id, &body).await?;
    let mut tx = immediate(&state).await?;
    let added = flows::passkey_register_finish_in(
        &state,
        &mut tx,
        &auth.user.id,
        verified,
        body.name.as_deref(),
    )
    .await?;
    record(
        &state,
        &mut tx,
        "passkey.added",
        &auth,
        &meta,
        Some(added.id.clone()),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(added))
}

/// Renames a passkey.
#[utoipa::path(
    patch,
    path = "/api/me/passkeys/{id}",
    params(("id" = String, Path, description = "Passkey id")),
    request_body = PasskeyRename,
    responses(
        (status = 200, description = "The renamed passkey", body = PasskeyView),
        (status = 400, description = "Blank or too long", body = ErrorBody),
        (status = 404, description = "Not one of your passkeys", body = ErrorBody),
    )
)]
pub(crate) async fn passkey_rename(
    State(state): State<AppState>,
    auth: AuthSession,
    meta: ReqMeta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PasskeyRename>,
) -> Result<Json<PasskeyView>, ApiError> {
    let mut tx = immediate(&state).await?;
    let info = match passkeys::rename(&mut tx, &auth.user.id, &id, &body.name).await {
        Err(aio_ops_auth::AuthError::NotFound) => return Err(no_such("passkey")),
        other => other?,
    };
    record(
        &state,
        &mut tx,
        "passkey.renamed",
        &auth,
        &meta,
        Some(id.clone()),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(PasskeyView::of(&info)?))
}

/// Removes a passkey, unless that would leave no way to sign in.
#[utoipa::path(
    delete,
    path = "/api/me/passkeys/{id}",
    params(("id" = String, Path, description = "Passkey id")),
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 204, description = "Passkey removed"),
        (status = 404, description = "Not one of your passkeys", body = ErrorBody),
        (status = 409, description = "It is the last usable way to sign in", body = ErrorBody),
    )
)]
pub(crate) async fn passkey_delete(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let mut tx = immediate(&state).await?;
    if !passkeys::delete(&mut tx, &auth.user.id, &id).await? {
        return Err(no_such("passkey"));
    }
    let methods = settings::auth_methods(&mut tx).await?;
    let after = guards::factors(&mut tx, &auth.user.id).await?;
    if !guards::usable(methods, after) {
        // Dropping `tx` puts the passkey back. Adding another passkey is not the
        // only way out: an owner can also turn on the sign-in method the
        // account's other credentials fit (Settings). The copy is fixed and
        // names the step any account can take on its own.
        return Err(ApiError::conflict(
            "Add another passkey before removing this one.",
        ));
    }
    record_credential_change(&state, &mut tx, "passkey.removed", &auth, &meta, Some(id)).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sets or changes the password. Changing needs the current one.
///
/// A wrong current password counts toward the same lockout keys as a password
/// sign-in (`second_factor::attempt_keys`, via `guarded`), so guessing it here
/// locks the account and the address out of signing in too.
#[utoipa::path(
    post,
    path = "/api/me/password",
    request_body = PasswordChange,
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 204, description = "Password set"),
        (status = 400, description = "Too short, too long or the current password is missing", body = ErrorBody),
        (status = 401, description = "The current password is wrong", body = ErrorBody),
        (status = 429, description = "Locked out", body = ErrorBody),
    )
)]
pub(crate) async fn me_set_password(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    let now = now_unix(&*state.clock);
    password::validate(&body.new_password)?;
    if auth.user.has_password {
        let current = body
            .current_password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| ApiError::validation("Enter your current password."))?;
        let keys = second_factor::attempt_keys(&auth.user.username, meta.ip);
        guarded(
            &state,
            Some(&auth.user),
            &meta,
            &keys,
            "password_change",
            second_factor::verify_password(
                &state.db,
                &state.passwords,
                &auth.user.username,
                current,
                meta.ip,
                now,
            ),
        )
        .await?;
    }
    let phc = state.passwords.hash(&body.new_password).await?;
    let mut tx = immediate(&state).await?;
    users::set_password_hash(&mut tx, &auth.user.id, Some(&phc)).await?;
    record_credential_change(&state, &mut tx, "password.set", &auth, &meta, None).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts enrolling an authenticator app. The secret is shown once.
#[utoipa::path(
    post,
    path = "/api/me/totp/start",
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 200, description = "The seed and QR code", body = TotpEnrolment),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn me_totp_start(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
) -> Result<Json<TotpEnrolment>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    Ok(Json(
        flows::totp_start_in(&state, &mut c, &auth.user.id).await?,
    ))
}

/// Confirms the authenticator app with a code from it.
#[utoipa::path(
    post,
    path = "/api/me/totp/confirm",
    request_body = TotpConfirmBody,
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 204, description = "Authenticator app enabled"),
        (status = 401, description = "That didn't match", body = ErrorBody),
        (status = 404, description = "The enrolment expired", body = ErrorBody),
    )
)]
pub(crate) async fn me_totp_confirm(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<TotpConfirmBody>,
) -> Result<StatusCode, ApiError> {
    let mut tx = immediate(&state).await?;
    flows::totp_confirm_in(&state, &mut tx, &auth.user.id, body).await?;
    record(&state, &mut tx, "totp.enabled", &auth, &meta, None).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Turns the authenticator app off and clears the password with it (a
/// password is only ever a first step), unless a passkey could not sign the
/// user in afterwards.
#[utoipa::path(
    delete,
    path = "/api/me/totp",
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 204, description = "Authenticator app and password removed"),
        (status = 409, description = "No passkey would be left to sign in with", body = ErrorBody),
    )
)]
pub(crate) async fn totp_delete(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
) -> Result<StatusCode, ApiError> {
    let mut tx = immediate(&state).await?;
    let methods = settings::auth_methods(&mut tx).await?;
    let now_has = guards::factors(&mut tx, &auth.user.id).await?;
    let after = Factors {
        has_password: false,
        totp_enabled: false,
        ..now_has
    };
    if !guards::usable(methods, after) {
        return Err(ApiError::conflict(if after.passkeys == 0 {
            "Add a passkey before turning off the authenticator app."
        } else {
            "Turn on passkey sign-in first, or you couldn't sign in."
        }));
    }
    users::clear_totp_and_password(&mut tx, &auth.user.id).await?;
    record_credential_change(&state, &mut tx, "totp.disabled", &auth, &meta, None).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces the recovery codes with a new set, shown once.
#[utoipa::path(
    post,
    path = "/api/me/recovery-codes/regenerate",
    responses(
        (status = 403, description = "Confirm it's you first (`sudo_required`)", body = ErrorBody),
        (status = 200, description = "The new codes; the old ones stop working", body = RecoveryCodes),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn regenerate_recovery(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let mut tx = immediate(&state).await?;
    let codes = flows::recovery_new_set_in(&state, &mut tx, &auth.user.id).await?;
    record(&state, &mut tx, "recovery.regenerated", &auth, &meta, None).await?;
    commit(tx).await?;
    Ok(Json(codes))
}
