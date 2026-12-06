//! Sudo mode: re-authenticate to unlock sensitive actions for ten minutes.
//!
//! A passkey assertion, or the password plus an authenticator code for users
//! without passkeys, rotates the session (the old cookie dies) and stamps the
//! new one with `sudo_until`.

use std::sync::atomic::{AtomicBool, Ordering};

use aio_ops_audit::AuditResult;
use aio_ops_auth::sessions::{self, StepUp};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{AuthError, csrf, guards, second_factor, settings};
use axum::Json;
use axum::extract::State;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs_proto::{PublicKeyCredential, RequestChallengeResponse};

use crate::audit_ctx;
use crate::cookies;
use crate::extract::{ApiJson, AuthSession, GatedSession, ReqMeta};
use crate::routes::auth::guarded;
use crate::util::{audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// How the user can confirm it is them.
#[derive(Debug, Serialize, ToSchema)]
pub struct SudoStart {
    /// `passkey` (answer `options`) or `password_totp` (send both fields to finish).
    pub method: String,
    /// Present for `passkey`.
    pub challenge_id: Option<String>,
    /// WebAuthn `PublicKeyCredentialRequestOptions`, present for `passkey`.
    #[schema(value_type = Option<Object>)]
    pub options: Option<RequestChallengeResponse>,
}

/// Either `challenge_id` with `credential`, or `password` with `code`.
#[derive(Deserialize, ToSchema)]
pub struct SudoFinish {
    pub challenge_id: Option<String>,
    /// The browser's `PublicKeyCredential` from `navigator.credentials.get`.
    #[schema(value_type = Option<Object>)]
    pub credential: Option<PublicKeyCredential>,
    pub password: Option<String>,
    /// An authenticator-app code.
    pub code: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SudoGranted {
    /// The CSRF token of the new session; the old one no longer works.
    pub csrf_token: String,
    /// RFC 3339 end of the sudo window.
    pub sudo_until: String,
}

/// Which way the user is confirming.
#[derive(Clone, Copy)]
enum Way {
    Passkey,
    Password,
}

impl Way {
    fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Password => "password_totp",
        }
    }
}

/// Offers the strongest way this user can confirm: a passkey if they have one.
/// Only methods turned on in the sign-in settings are offered.
#[utoipa::path(
    post,
    path = "/api/auth/sudo/start",
    responses(
        (status = 200, description = "How to confirm", body = SudoStart),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`ip_blocked`: the allowlist guards sensitive actions and this address is not on it", body = ErrorBody),
        (status = 409, description = "The account has nothing to confirm with", body = ErrorBody),
    )
)]
pub(crate) async fn sudo_start(
    State(state): State<AppState>,
    GatedSession(auth): GatedSession,
) -> Result<Json<SudoStart>, ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let factors = guards::factors(&mut c, &auth.user.id).await?;
    let methods = settings::auth_methods(&mut c).await?;
    drop(c);
    if methods.passkey && factors.passkeys > 0 {
        let (challenge_id, options) = state
            .passkeys
            .start_reauth(&state.db, &auth.user.id, now)
            .await?;
        return Ok(Json(SudoStart {
            method: Way::Passkey.as_str().to_owned(),
            challenge_id: Some(challenge_id),
            options: Some(options),
        }));
    }
    if methods.password_totp && factors.has_password && factors.totp_enabled {
        return Ok(Json(SudoStart {
            method: Way::Password.as_str().to_owned(),
            challenge_id: None,
            options: None,
        }));
    }
    Err(ApiError::conflict(
        "Add a passkey or an authenticator app first, so there is a way to confirm it's you.",
    ))
}

/// Checks the password, then the authenticator code, for the session's user.
async fn confirm_password(
    state: &AppState,
    auth: &AuthSession,
    meta: &ReqMeta,
    password: &str,
    code: &str,
    now: i64,
) -> Result<(), AuthError> {
    second_factor::verify_password(
        &state.db,
        &state.passwords,
        &auth.user.username,
        password,
        meta.ip,
        now,
    )
    .await?;
    second_factor::verify_totp(&state.db, &state.key, &auth.user.id, code, meta.ip, now).await
}

/// The audit entry for a sudo attempt: `auth.sudo` (Ok) or `auth.sudo_failed`
/// (Denied), the same shape on both paths.
fn sudo_entry(
    action: &str,
    auth: &AuthSession,
    meta: &ReqMeta,
    way: Way,
    result: AuditResult,
) -> aio_ops_audit::AuditEntry {
    audit_ctx::entry(
        action,
        Some(&auth.user),
        meta,
        None,
        serde_json::json!({ "method": way.as_str() }),
        result,
    )
}

/// Writes `auth.sudo_failed`, unless this address already used its share of
/// failure rows for the minute.
async fn audit_failed(
    state: &AppState,
    auth: &AuthSession,
    meta: &ReqMeta,
    way: Way,
    now: i64,
) -> Result<(), ApiError> {
    if !state.failed_auth_log.admit_ip(meta.ip, now) {
        return Ok(());
    }
    state
        .audit
        .append(sudo_entry(
            "auth.sudo_failed",
            auth,
            meta,
            way,
            AuditResult::Denied,
        ))
        .await
        .map_err(|e| internal(e, "cannot write the sudo audit entry"))?;
    Ok(())
}

/// Confirms the user and starts a sudo window on a fresh session.
#[utoipa::path(
    post,
    path = "/api/auth/sudo/finish",
    request_body = SudoFinish,
    responses(
        (status = 200, description = "Sudo granted; the new session cookie is set", body = SudoGranted),
        (status = 400, description = "Neither a passkey answer nor a password and code", body = ErrorBody),
        (status = 401, description = "That didn't match", body = ErrorBody),
        (status = 403, description = "`ip_blocked` (the allowlist guards sensitive actions and this address is not on it) or `forbidden` (that method is turned off, or a passkey is required)", body = ErrorBody),
        (status = 429, description = "Locked out", body = ErrorBody),
    )
)]
pub(crate) async fn sudo_finish(
    State(state): State<AppState>,
    GatedSession(auth): GatedSession,
    meta: ReqMeta,
    jar: CookieJar,
    ApiJson(body): ApiJson<SudoFinish>,
) -> Result<(CookieJar, Json<SudoGranted>), ApiError> {
    let now = now_unix(&*state.clock);
    let user_id = auth.user.id.as_str();
    let methods = {
        let mut c = state
            .db
            .acquire()
            .await
            .map_err(|e| internal(e, "cannot get a database connection"))?;
        settings::auth_methods(&mut c).await?
    };
    // `failed`: a credential was checked and did not match (or tripped the lock).
    let (way, attempt, failed) = match body {
        SudoFinish {
            challenge_id: Some(_),
            credential: Some(_),
            ..
        } if !methods.passkey => {
            return Err(ApiError::forbidden("Passkey sign-in is turned off."));
        }
        SudoFinish {
            challenge_id: Some(challenge_id),
            credential: Some(credential),
            ..
        } => {
            let result = state
                .passkeys
                .finish_reauth(&state.db, &challenge_id, user_id, &credential, now)
                .await;
            let failed = matches!(result, Err(AuthError::Mismatch));
            (
                Way::Passkey,
                result.map_err(|e| ApiError::from_auth(e, now)),
                failed,
            )
        }
        SudoFinish {
            password: Some(_),
            code: Some(_),
            ..
        } if !methods.password_totp => {
            return Err(ApiError::forbidden("Password sign-in is turned off."));
        }
        SudoFinish {
            password: Some(password),
            code: Some(code),
            ..
        } => {
            // Spec 9.5: password and code are for users without a usable passkey.
            let mut c = state
                .db
                .acquire()
                .await
                .map_err(|e| internal(e, "cannot get a database connection"))?;
            let factors = guards::factors(&mut c, user_id).await?;
            drop(c);
            if methods.passkey && factors.passkeys > 0 {
                return Err(ApiError::forbidden("Confirm with your passkey instead."));
            }
            // `guarded` refuses a locked account before anything is checked
            // or audited, and audits the attempt that trips the lock.
            let keys = second_factor::attempt_keys(&auth.user.username, meta.ip);
            let failed = AtomicBool::new(false);
            let result = guarded(&state, &meta, &keys, "sudo", async {
                let result = confirm_password(&state, &auth, &meta, &password, &code, now).await;
                failed.store(
                    matches!(result, Err(AuthError::Mismatch | AuthError::Locked { .. })),
                    Ordering::Relaxed,
                );
                result
            })
            .await;
            (Way::Password, result, failed.load(Ordering::Relaxed))
        }
        _ => {
            return Err(ApiError::validation(
                "Send a passkey answer, or your password and an authenticator code.",
            ));
        }
    };
    if failed {
        audit_failed(&state, &auth, &meta, way, now).await?;
    }
    attempt?;

    let mut tx = immediate(&state).await?;
    // The session was revoked while the user was confirming: nothing to elevate.
    let (token, session) = sessions::rotate(
        &mut tx,
        &auth.session.id,
        Some(&meta.ip.to_string()),
        meta.user_agent.as_deref(),
        now,
    )
    .await
    .map_err(|e| match e {
        AuthError::NotFound => ApiError::unauthorized(),
        other => other.into(),
    })?;
    let until = sessions::grant(&mut tx, &session.id, StepUp::Sudo, now).await?;
    if matches!(way, Way::Password) {
        second_factor::clear_user_lock(&mut tx, &auth.user.username).await?;
    }
    audit_in(
        &state,
        &mut tx,
        sudo_entry("auth.sudo", &auth, &meta, way, AuditResult::Ok),
    )
    .await?;
    commit(tx).await?;
    Ok((
        jar.add(cookies::session_cookie(&token)),
        Json(SudoGranted {
            csrf_token: csrf::token(&state.key, &session.id),
            sudo_until: rfc3339(until)?,
        }),
    ))
}
