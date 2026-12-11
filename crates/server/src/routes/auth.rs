//! Sign-in: passkey, password then authenticator code, and recovery codes.
//!
//! Every route here is anonymous. Failures answer alike wherever the reason
//! would help someone probe for accounts (F17), and the lockout keys live in
//! `aio_ops_auth::lockout`.

use std::future::Future;

use aio_ops_audit::AuditResult;
use aio_ops_auth::challenges::{self, ChallengeKind};
use aio_ops_auth::settings::{self, AuthMethods};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{AuthError, User, guards, lockout, recovery, second_factor, users};
use aio_ops_db::sqlx;
use axum::Json;
use axum::extract::State;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs_proto::{PublicKeyCredential, RequestChallengeResponse};

use crate::audit_ctx;
use crate::cookies;
use crate::extract::{ApiJson, ReqMeta};
use crate::routes::access::errors;
use crate::routes::session::{SignedIn, sign_in, sign_in_in};
use crate::util::{audit_in, commit, immediate, internal};
use crate::{ApiError, AppState, ErrorBody, signals};

/// How long a password-step ticket stays valid.
const TICKET_TTL_S: i64 = 300;

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasskeyStartBody {
    /// Honoured only by test builds. Production builds ignore it and always
    /// start a discoverable sign-in, so this endpoint reveals nothing about
    /// which accounts or passkeys exist.
    pub username: Option<String>,
}

/// A started passkey sign-in: hand `options` to the browser.
#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeySigninChallenge {
    pub challenge_id: String,
    /// WebAuthn `PublicKeyCredentialRequestOptions`, as the browser expects them.
    #[schema(value_type = Object)]
    pub options: RequestChallengeResponse,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasskeySigninBody {
    pub challenge_id: String,
    /// The browser's `PublicKeyCredential` from `navigator.credentials.get`.
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordSigninBody {
    pub username: String,
    pub password: String,
}

/// The first step of a password sign-in passed: pick a second factor.
#[derive(Debug, Serialize, ToSchema)]
pub struct PasswordStep {
    /// Single-use bearer ticket for the second step; valid for five minutes.
    pub ticket: String,
    /// What the user can finish with, in order: `totp`, `passkey`, `recovery`.
    pub methods: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct TotpSigninBody {
    pub ticket: String,
    pub code: String,
}

#[derive(Deserialize, ToSchema)]
pub struct RecoverySigninBody {
    /// From the password step. Without it, `username` names the account.
    pub ticket: Option<String>,
    pub username: Option<String>,
    /// A recovery code, `XXXXX-XXXXX` or without the dash.
    pub code: String,
}

async fn methods(state: &AppState) -> Result<AuthMethods, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    Ok(settings::auth_methods(&mut c).await?)
}

fn passkey_off() -> ApiError {
    ApiError::forbidden("Passkey sign-in is turned off.")
}

async fn require_password_method(state: &AppState) -> Result<(), ApiError> {
    if methods(state).await?.password_totp {
        Ok(())
    } else {
        Err(ApiError::forbidden("Password sign-in is turned off."))
    }
}

/// Runs `attempt` unless one of `keys` is already locked, and appends
/// `auth.locked` (throttled per address) when this very attempt tripped a lock.
/// `actor` is the signed-in user, for a step-up; `None` before sign-in.
pub(crate) async fn guarded<T>(
    state: &AppState,
    actor: Option<&User>,
    meta: &ReqMeta,
    keys: &[String],
    scope: &str,
    attempt: impl Future<Output = Result<T, AuthError>>,
) -> Result<T, ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    lockout::check(&mut c, keys, now)
        .await
        .map_err(|e| ApiError::from_auth(e, now))?;
    drop(c);
    match attempt.await {
        Ok(v) => Ok(v),
        Err(e @ AuthError::Locked { .. }) => {
            if state.failed_auth_log.admit_ip(meta.ip, now) {
                state
                    .audit
                    .append(audit_ctx::entry(
                        "auth.locked",
                        actor,
                        meta,
                        None,
                        serde_json::json!({ "scope": scope }),
                        AuditResult::Denied,
                    ))
                    .await
                    .map_err(|e| internal(e, "cannot write the lockout audit entry"))?;
            }
            Err(ApiError::from_auth(e, now))
        }
        Err(e) => Err(ApiError::from_auth(e, now)),
    }
}

/// Starts a passkey sign-in.
#[utoipa::path(
    post,
    path = "/api/auth/passkey/start",
    request_body = PasskeyStartBody,
    responses(
        (status = 200, description = "WebAuthn request options", body = PasskeySigninChallenge),
        (status = 403, description = "Passkey sign-in is turned off", body = ErrorBody),
    )
)]
pub(crate) async fn signin_passkey_start(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<PasskeyStartBody>,
) -> Result<Json<PasskeySigninChallenge>, ApiError> {
    if !methods(&state).await?.passkey {
        return Err(passkey_off());
    }
    let PasskeyStartBody { username } = body;
    // A username-first challenge would tell a prober which accounts have
    // passkeys and hand out their credential ids, so only test builds (whose
    // software authenticator cannot discover) take that path.
    #[cfg(not(feature = "e2e-test-hooks"))]
    let username = {
        drop(username);
        None::<String>
    };
    let now = now_unix(&*state.clock);
    let (challenge_id, options) = state
        .passkeys
        .start_authentication(&state.db, username.as_deref(), now)
        .await?;
    Ok(Json(PasskeySigninChallenge {
        challenge_id,
        options,
    }))
}

/// Finishes a passkey sign-in and starts a session.
#[utoipa::path(
    post,
    path = "/api/auth/passkey/finish",
    request_body = PasskeySigninBody,
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SignedIn),
        (status = 401, description = "The browser's answer did not verify", body = ErrorBody),
        (status = 403, description = "Passkey sign-in is turned off", body = ErrorBody),
    )
)]
pub(crate) async fn signin_passkey_finish(
    State(state): State<AppState>,
    meta: ReqMeta,
    jar: CookieJar,
    ApiJson(body): ApiJson<PasskeySigninBody>,
) -> Result<(CookieJar, Json<SignedIn>), ApiError> {
    if !methods(&state).await?.passkey {
        return Err(passkey_off());
    }
    let now = now_unix(&*state.clock);
    // A passkey is not guessable, so this never consults the lockout keys.
    match state
        .passkeys
        .finish_authentication(&state.db, &body.challenge_id, &body.credential, now)
        .await
    {
        Ok((user, _)) => {
            let (jar, signed_in) = sign_in(&state, &user, &meta, jar, "passkey").await?;
            signals::signed_in(&state, &user.id, &meta);
            Ok((jar, Json(signed_in)))
        }
        Err(AuthError::Mismatch) => {
            // Passkey failures never lock, so this is the path a flood takes:
            // only the first few per address per minute reach the log.
            if state.failed_auth_log.admit_ip(meta.ip, now) {
                state
                    .audit
                    .append(audit_ctx::entry(
                        "auth.signin_failed",
                        None,
                        &meta,
                        None,
                        serde_json::json!({ "method": "passkey" }),
                        AuditResult::Denied,
                    ))
                    .await
                    .map_err(|e| internal(e, "cannot write the failed sign-in audit entry"))?;
            }
            Err(ApiError::mismatch())
        }
        Err(e) => Err(e.into()),
    }
}

/// Checks the username and password; the second step follows.
#[utoipa::path(
    post,
    path = "/api/auth/password",
    request_body = PasswordSigninBody,
    responses(
        (status = 200, description = "Password accepted; finish with a second factor", body = PasswordStep),
        (status = 401, description = "Unknown user or wrong password (indistinguishable)", body = ErrorBody),
        (status = 403, description = "Password sign-in is off, or the account has no second factor", body = ErrorBody),
        (status = 429, description = "Locked out", body = ErrorBody),
    )
)]
pub(crate) async fn signin_password(
    State(state): State<AppState>,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasswordSigninBody>,
) -> Result<Json<PasswordStep>, ApiError> {
    require_password_method(&state).await?;
    let now = now_unix(&*state.clock);
    let keys = second_factor::attempt_keys(&body.username, meta.ip);
    let user = guarded(
        &state,
        None,
        &meta,
        &keys,
        "password",
        second_factor::verify_password(
            &state.db,
            &state.passwords,
            &body.username,
            &body.password,
            meta.ip,
            now,
        ),
    )
    .await?;

    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let factors = guards::factors(&mut c, &user.id).await?;
    if !factors.totp_enabled && factors.passkeys == 0 {
        return Err(ApiError::forbidden(
            "This account has no second factor, so it can't sign in with a password.",
        ));
    }
    let mut offered = Vec::new();
    if factors.totp_enabled {
        offered.push("totp".to_owned());
    }
    if factors.passkeys > 0 && methods(&state).await?.passkey {
        offered.push("passkey".to_owned());
    }
    if recovery::remaining(&mut c, &user.id).await? > 0 {
        offered.push("recovery".to_owned());
    }
    let ticket = challenges::put_secret(
        &mut c,
        ChallengeKind::PasswordOk,
        Some(&user.id),
        &serde_json::json!({}),
        TICKET_TTL_S,
        now,
    )
    .await?;
    Ok(Json(PasswordStep {
        ticket,
        methods: offered,
    }))
}

/// The enabled user a password-step ticket was issued for. A database error is
/// an error (500), never "no such ticket" (401).
async fn ticket_user(state: &AppState, ticket: &str, now: i64) -> Result<Option<User>, AuthError> {
    let mut c = state.db.acquire().await?;
    let Some((Some(user_id), _)) =
        challenges::get_secret(&mut c, ticket, ChallengeKind::PasswordOk, now).await?
    else {
        return Ok(None);
    };
    Ok(users::by_id(&mut c, &user_id)
        .await?
        .filter(|u| u.disabled_at.is_none()))
}

/// Finishes a password sign-in with an authenticator-app code.
#[utoipa::path(
    post,
    path = "/api/auth/totp",
    request_body = TotpSigninBody,
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SignedIn),
        (status = 401, description = "`ticket_expired`: the ticket is unknown, used or past its five minutes. `unauthorized`: a wrong or used code; the message says how many tries are left", body = ErrorBody),
        (status = 403, description = "Password sign-in is turned off", body = ErrorBody),
        (status = 429, description = "Locked out", body = ErrorBody),
    )
)]
pub(crate) async fn signin_totp(
    State(state): State<AppState>,
    meta: ReqMeta,
    jar: CookieJar,
    ApiJson(body): ApiJson<TotpSigninBody>,
) -> Result<(CookieJar, Json<SignedIn>), ApiError> {
    require_password_method(&state).await?;
    let now = now_unix(&*state.clock);
    // A missing ticket is not a guess at a code, so it counts no failure.
    let user = ticket_user(&state, &body.ticket, now)
        .await?
        .ok_or_else(errors::ticket_expired)?;
    let keys = lockout::password_keys(&user.username, meta.ip);
    // A wrong code comes back as `Ok(false)` so the answer can say how many
    // tries are left; the failure that locks still comes back as `Locked`.
    let matched = guarded(&state, None, &meta, &keys, "totp", async {
        match second_factor::verify_totp(&state.db, &state.key, &user.id, &body.code, meta.ip, now)
            .await
        {
            Ok(()) => Ok(true),
            Err(AuthError::Mismatch) => Ok(false),
            Err(e) => Err(e),
        }
    })
    .await?;
    if !matched {
        return Err(totp_mismatch(&state, &keys, now).await?);
    }
    spend_ticket(&state, &body.ticket, now).await?;
    let (jar, signed_in) = sign_in(&state, &user, &meta, jar, "password_totp").await?;
    signals::signed_in(&state, &user.id, &meta);
    Ok((jar, Json(signed_in)))
}

/// The answer to a wrong authenticator code: how many tries are left before
/// the lockout (C3). The ticket proves the password, so naming the count leaks
/// nothing a prober could not already see; the password step stays generic.
/// Of the user and address keys, the one nearer to locking decides.
async fn totp_mismatch(state: &AppState, keys: &[String], now: i64) -> Result<ApiError, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let mut used = 0_i64;
    for key in keys {
        let count: Option<i64> = sqlx::query_scalar(
            "SELECT count FROM auth_failures WHERE key = ? AND ? - window_start < ?",
        )
        .bind(key)
        .bind(now)
        .bind(lockout::WINDOW_S)
        .fetch_optional(&mut *c)
        .await
        .map_err(|e| internal(e, "cannot read the failure count"))?;
        used = used.max(count.unwrap_or(0));
    }
    let left = lockout::MAX_FAILURES - used;
    Ok(if left > 0 {
        errors::totp_mismatch(left)
    } else {
        ApiError::mismatch()
    })
}

/// Uses the ticket up. Of two requests racing on one ticket only one wins.
async fn spend_ticket(state: &AppState, ticket: &str, now: i64) -> Result<(), ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    challenges::take_secret(&mut c, ticket, ChallengeKind::PasswordOk, now)
        .await?
        .map(|_| ())
        .ok_or_else(errors::ticket_expired)
}

/// Counts a failed recovery attempt and returns its error (`Locked` on the
/// failure that trips the lock, else `Mismatch`).
async fn recovery_denied(state: &AppState, meta: &ReqMeta, keys: &[String], now: i64) -> ApiError {
    let counted = guarded(state, None, meta, keys, "recovery", async {
        Err::<std::convert::Infallible, _>(
            second_factor::recovery_failed(&state.db, meta.ip, now).await,
        )
    })
    .await;
    match counted {
        Err(e) => e,
        Ok(never) => match never {},
    }
}

/// Counts a recovery attempt whose ticket is gone like any failed attempt (as
/// before C2), then answers `ticket_expired` unless that failure locked.
async fn recovery_ticket_expired(
    state: &AppState,
    meta: &ReqMeta,
    keys: &[String],
    now: i64,
) -> ApiError {
    let counted = guarded(state, None, meta, keys, "recovery", async {
        match second_factor::recovery_failed(&state.db, meta.ip, now).await {
            AuthError::Mismatch => Ok(()),
            e => Err(e),
        }
    })
    .await;
    match counted {
        Ok(()) => errors::ticket_expired(),
        Err(e) => e,
    }
}

/// Signs in with a one-time recovery code.
#[utoipa::path(
    post,
    path = "/api/auth/recovery",
    request_body = RecoverySigninBody,
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SignedIn),
        (status = 401, description = "`ticket_expired`: a ticket was sent and is unknown, used or past its five minutes. `unauthorized`: unknown account or wrong code (indistinguishable)", body = ErrorBody),
        (status = 429, description = "Locked out for this address", body = ErrorBody),
    )
)]
pub(crate) async fn signin_recovery(
    State(state): State<AppState>,
    meta: ReqMeta,
    jar: CookieJar,
    ApiJson(body): ApiJson<RecoverySigninBody>,
) -> Result<(CookieJar, Json<SignedIn>), ApiError> {
    let now = now_unix(&*state.clock);
    let keys = lockout::recovery_keys(meta.ip);
    // The lockout check and the lookup run before the write transaction; the
    // code's spend, the ticket, the session and both audit rows commit as one,
    // so any failure leaves the code unused.
    let candidate = guarded(&state, None, &meta, &keys, "recovery", async {
        match (&body.ticket, &body.username) {
            (Some(ticket), _) => ticket_user(&state, ticket, now).await,
            (None, Some(name)) => {
                let mut c = state.db.acquire().await?;
                Ok(users::by_username(&mut c, name).await?)
            }
            (None, None) => Ok(None),
        }
    })
    .await?;
    // No usable candidate: nothing to spend, so no write transaction either.
    if body.ticket.is_some() && candidate.is_none() {
        return Err(recovery_ticket_expired(&state, &meta, &keys, now).await);
    }
    let Some(user) = second_factor::recovery_candidate(candidate) else {
        return Err(recovery_denied(&state, &meta, &keys, now).await);
    };
    let mut tx = immediate(&state).await?;
    if !second_factor::spend_recovery_in(&mut tx, &state.key, &user, &body.code, now).await? {
        drop(tx);
        return Err(recovery_denied(&state, &meta, &keys, now).await);
    }
    if let Some(ticket) = &body.ticket {
        challenges::delete_secret(&mut tx, ticket).await?;
    }
    let (token, signed_in) = sign_in_in(&state, &mut tx, &user, &meta, &jar, "recovery").await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "auth.recovery_used",
            Some(&user),
            &meta,
            None,
            serde_json::json!({ "left": signed_in.recovery_codes_left }),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    signals::signed_in(&state, &user.id, &meta);
    Ok((jar.add(cookies::session_cookie(&token)), Json(signed_in)))
}
