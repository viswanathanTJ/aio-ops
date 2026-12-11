// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The secrets step-up (spec §7.4): a user-verifying passkey assertion opens a
//! 5-minute secrets window on the session. Passkey only: password, codes and
//! recovery codes never grant it. With `with_sudo` the same assertion also
//! opens a sudo window; the session then rotates like a sudo confirmation.

use aio_ops_audit::{AuditEntry, AuditResult};
use aio_ops_auth::sessions::{self, StepUp};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{AuthError, csrf, passkeys, settings};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;

use super::dto::{SecretsFinish, SecretsGranted, SecretsStart, errors};
use crate::audit_ctx;
use crate::cookies;
use crate::extract::{ApiJson, AuthSession, GatedSession, ReqMeta};
use crate::util::{audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

const ACTION: &str = "auth.secrets_stepup";

/// The audit entry for a step-up attempt; the same shape on success and failure.
fn entry(auth: &AuthSession, meta: &ReqMeta, with_sudo: bool, result: AuditResult) -> AuditEntry {
    audit_ctx::entry(
        ACTION,
        Some(&auth.user),
        meta,
        None,
        serde_json::json!({ "method": "passkey", "with_sudo": with_sudo }),
        result,
    )
}

/// Writes the Denied row for an assertion that did not match, unless this
/// address already used its share of failure rows for the minute.
async fn audit_failed(
    state: &AppState,
    auth: &AuthSession,
    meta: &ReqMeta,
    with_sudo: bool,
    now: i64,
) -> Result<(), ApiError> {
    if !state.failed_auth_log.admit_ip(meta.ip, now) {
        return Ok(());
    }
    state
        .audit
        .append(entry(auth, meta, with_sudo, AuditResult::Denied))
        .await
        .map_err(|e| internal(e, "cannot write the secrets step-up audit entry"))?;
    Ok(())
}

/// The C1 answer to an assertion that did not match: 403, so the web client
/// does not read it as a lost session.
fn mismatch() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "mismatch",
        "That didn't match. Try again.",
    )
}

/// Starts a passkey assertion for the secrets step-up. The passkey sign-in
/// setting does not apply: this is not sign-in (R19).
#[utoipa::path(
    post,
    operation_id = "vault_secrets_start",
    path = "/api/auth/secrets/start",
    responses(
        (status = 200, description = "Answer `options` with a passkey", body = SecretsStart),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`passkey_required` (the account has no passkey) or `ip_blocked`", body = ErrorBody),
        (status = 429, description = "More than 10 starts a minute on this session", body = ErrorBody),
    )
)]
pub(crate) async fn start(
    State(state): State<AppState>,
    GatedSession(auth): GatedSession,
) -> Result<Json<SecretsStart>, ApiError> {
    state
        .vault
        .stepup_start
        .check(&auth.session.id)
        .map_err(ApiError::rate_limited)?;
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let count = passkeys::count(&mut c, &auth.user.id).await?;
    drop(c);
    if count == 0 {
        return Err(errors::passkey_required());
    }
    let (challenge_id, options) = state
        .passkeys
        .start_reauth(&state.db, &auth.user.id, now)
        .await?;
    Ok(Json(SecretsStart {
        challenge_id,
        options,
    }))
}

/// Checks the assertion and opens the secrets window (and, with `with_sudo`,
/// a sudo window on a rotated session).
#[utoipa::path(
    post,
    operation_id = "vault_secrets_finish",
    path = "/api/auth/secrets/finish",
    request_body = SecretsFinish,
    responses(
        (status = 200, description = "Step-up granted; with `with_sudo` the new session cookie is set", body = SecretsGranted),
        (status = 400, description = "The body is not valid", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`mismatch` (that didn't match), `ip_blocked`, or `forbidden` (`with_sudo` while passkey sign-in is turned off)", body = ErrorBody),
    )
)]
pub(crate) async fn finish(
    State(state): State<AppState>,
    GatedSession(auth): GatedSession,
    meta: ReqMeta,
    jar: CookieJar,
    ApiJson(body): ApiJson<SecretsFinish>,
) -> Result<(CookieJar, Json<SecretsGranted>), ApiError> {
    let now = now_unix(&*state.clock);
    let with_sudo = body.with_sudo;
    if with_sudo {
        // Sudo follows the sign-in settings (routes/sudo.rs); refuse before
        // the challenge is used up.
        let mut c = state
            .db
            .acquire()
            .await
            .map_err(|e| internal(e, "cannot get a database connection"))?;
        if !settings::auth_methods(&mut c).await?.passkey {
            return Err(ApiError::forbidden("Passkey sign-in is turned off."));
        }
    }
    match state
        .passkeys
        .finish_reauth(
            &state.db,
            &body.challenge_id,
            &auth.user.id,
            &body.credential,
            now,
        )
        .await
    {
        Ok(()) => {}
        Err(AuthError::Mismatch) => {
            audit_failed(&state, &auth, &meta, with_sudo, now).await?;
            return Err(mismatch());
        }
        Err(e) => return Err(ApiError::from_auth(e, now)),
    }

    let mut tx = immediate(&state).await?;
    // The session was revoked while the user was confirming: nothing to elevate.
    let gone = |e| match e {
        AuthError::NotFound => ApiError::unauthorized(),
        other => other.into(),
    };
    let (rotated, session_id) = if with_sudo {
        // Rotation drops every step-up, so both are granted on the new session.
        let (token, session) = sessions::rotate(
            &mut tx,
            &auth.session.id,
            Some(&meta.ip.to_string()),
            meta.user_agent.as_deref(),
            now,
        )
        .await
        .map_err(gone)?;
        let id = session.id.clone();
        (Some(token), id)
    } else {
        (None, auth.session.id.clone())
    };
    let sudo_until = if with_sudo {
        Some(
            sessions::grant(&mut tx, &session_id, StepUp::Sudo, now)
                .await
                .map_err(gone)?,
        )
    } else {
        None
    };
    let secrets_until = sessions::grant(&mut tx, &session_id, StepUp::Secrets, now)
        .await
        .map_err(gone)?;
    audit_in(
        &state,
        &mut tx,
        entry(&auth, &meta, with_sudo, AuditResult::Ok),
    )
    .await?;
    commit(tx).await?;

    let jar = match &rotated {
        Some(token) => jar.add(cookies::session_cookie(token)),
        None => jar,
    };
    Ok((
        jar,
        Json(SecretsGranted {
            secrets_until: rfc3339(secrets_until)?,
            sudo_until: sudo_until.map(rfc3339).transpose()?,
            csrf_token: rotated
                .as_ref()
                .map(|_| csrf::token(&state.key, &session_id)),
        }),
    ))
}
