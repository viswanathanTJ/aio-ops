//! The signed-in session: who am I, sign-out, and the sign-in helper.

use aio_ops_audit::AuditResult;
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{User, csrf, passkeys, recovery, second_factor, sessions};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::Serialize;
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::cookies;
use crate::extract::{AuthSession, ReqMeta, live_session};
use crate::{ApiError, AppState, ErrorBody};

#[derive(Debug, Serialize, ToSchema)]
pub struct UserSummary {
    pub id: String,
    pub username: String,
    pub display_name: String,
    /// `owner`, `operator` or `viewer`.
    pub role: String,
}

impl From<&User> for UserSummary {
    fn from(u: &User) -> Self {
        Self {
            id: u.id.clone(),
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            role: u.role.as_str().to_owned(),
        }
    }
}

/// What a sign-in answers with.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignedIn {
    pub user: UserSummary,
    pub csrf_token: String,
    pub recovery_codes_left: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionInfo {
    pub user: UserSummary,
    pub csrf_token: String,
    /// RFC 3339 end of the sudo window, if one is active.
    pub sudo_until: Option<String>,
    pub passkey_count: i64,
    pub recovery_codes_left: i64,
    pub totp_enabled: bool,
    pub has_password: bool,
}

fn internal(e: impl std::fmt::Display, what: &str) -> ApiError {
    tracing::error!(error = %e, "{what}");
    ApiError::internal()
}

fn rfc3339(unix: i64) -> Result<String, ApiError> {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|e| internal(e, "bad timestamp"))?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| internal(e, "cannot format timestamp"))
}

/// Ends any session in `jar`, starts a fresh one for `user` and sets its
/// cookie. Called by every successful sign-in route after its checks.
#[expect(dead_code, reason = "first caller lands with the sign-in routes")]
pub(crate) async fn sign_in(
    state: &AppState,
    user: &User,
    meta: &ReqMeta,
    jar: CookieJar,
    method: &str,
) -> Result<(CookieJar, SignedIn), ApiError> {
    let now = now_unix(&*state.clock);
    let old = live_session(state, &jar).await?;
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal(e, "cannot start sign-in transaction"))?;
    if let Some((_, old)) = old {
        sessions::revoke(&mut tx, &old.id, now).await?;
    }
    let ip = meta.ip.to_string();
    let (token, session) = sessions::create(
        &mut tx,
        &user.id,
        Some(&ip),
        meta.user_agent.as_deref(),
        now,
    )
    .await?;
    second_factor::clear_user_lock(&mut tx, &user.username).await?;
    let recovery_codes_left = recovery::remaining(&mut tx, &user.id).await?;
    tx.commit()
        .await
        .map_err(|e| internal(e, "cannot commit sign-in"))?;
    state
        .audit
        .append(audit_ctx::entry(
            "auth.signin",
            Some(user),
            meta,
            None,
            serde_json::json!({ "method": method }),
            AuditResult::Ok,
        ))
        .await
        .map_err(|e| internal(e, "cannot write the sign-in audit entry"))?;
    let signed_in = SignedIn {
        user: user.into(),
        csrf_token: csrf::token(&state.key, &session.id),
        recovery_codes_left,
    };
    Ok((jar.add(cookies::session_cookie(&token)), signed_in))
}

/// The signed-in user and what the UI needs to act as them.
#[utoipa::path(
    get,
    path = "/api/session",
    responses(
        (status = 200, description = "The current session", body = SessionInfo),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn session(
    State(state): State<AppState>,
    auth: AuthSession,
) -> Result<Json<SessionInfo>, ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let passkey_count = passkeys::count(&mut c, &auth.user.id).await?;
    let recovery_codes_left = recovery::remaining(&mut c, &auth.user.id).await?;
    let sudo_until = auth
        .session
        .sudo_until
        .filter(|u| now < *u)
        .map(rfc3339)
        .transpose()?;
    Ok(Json(SessionInfo {
        user: (&auth.user).into(),
        csrf_token: csrf::token(&state.key, &auth.session.id),
        sudo_until,
        passkey_count,
        recovery_codes_left,
        totp_enabled: auth.user.totp_enabled,
        has_password: auth.user.has_password,
    }))
}

/// Ends the current session.
#[utoipa::path(
    post,
    path = "/api/auth/logout",
    responses(
        (status = 204, description = "Signed out"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "CSRF token missing or wrong", body = ErrorBody),
    )
)]
pub(crate) async fn logout(
    State(state): State<AppState>,
    auth: AuthSession,
    meta: ReqMeta,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    sessions::revoke(&mut c, &auth.session.id, now).await?;
    drop(c);
    state
        .audit
        .append(audit_ctx::entry(
            "auth.signout",
            Some(&auth.user),
            &meta,
            None,
            serde_json::json!({}),
            AuditResult::Ok,
        ))
        .await
        .map_err(|e| internal(e, "cannot write the sign-out audit entry"))?;
    Ok((jar.add(cookies::removal()), StatusCode::NO_CONTENT))
}
