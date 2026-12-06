//! The signed-in session: who am I, sign-out, and the sign-in helper.

use aio_ops_audit::AuditResult;
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{User, csrf, passkeys, recovery, second_factor, sessions};
use aio_ops_db::sqlx::SqliteConnection;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::Serialize;
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::cookies;
use crate::extract::{AuthSession, ReqMeta};
use crate::util::{audit_in, commit, immediate, internal, rfc3339};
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

/// Sign-in on the caller's write transaction: ends the session in `jar`,
/// starts a fresh one for `user`, forgives the user's lockout and writes
/// `auth.signin`. Returns the new session token and the answer; the caller
/// commits, then builds the cookie, so a failure anywhere leaves no session.
pub(crate) async fn sign_in_in(
    state: &AppState,
    db: &mut SqliteConnection,
    user: &User,
    meta: &ReqMeta,
    jar: &CookieJar,
    method: &str,
) -> Result<(String, SignedIn), ApiError> {
    let now = now_unix(&*state.clock);
    if let Some(token) = jar
        .get(cookies::SESSION_COOKIE)
        .map(|c| c.value().to_owned())
        && let Some(old) = sessions::lookup(db, &token, now, true).await?
    {
        sessions::revoke(db, &old.id, now).await?;
    }
    let ip = meta.ip.to_string();
    let (token, session) =
        sessions::create(db, &user.id, Some(&ip), meta.user_agent.as_deref(), now).await?;
    second_factor::clear_user_lock(db, &user.username).await?;
    let recovery_codes_left = recovery::remaining(db, &user.id).await?;
    state
        .audit
        .append_in(
            db,
            audit_ctx::entry(
                "auth.signin",
                Some(user),
                meta,
                None,
                serde_json::json!({ "method": method }),
                AuditResult::Ok,
            ),
        )
        .await
        .map_err(|e| internal(e, "cannot write the sign-in audit entry"))?;
    let signed_in = SignedIn {
        user: user.into(),
        csrf_token: csrf::token(&state.key, &session.id),
        recovery_codes_left,
    };
    Ok((token, signed_in))
}

/// Ends any session in `jar`, starts a fresh one for `user` and sets its
/// cookie, all in one transaction. Called by every successful sign-in route
/// after its checks.
pub(crate) async fn sign_in(
    state: &AppState,
    user: &User,
    meta: &ReqMeta,
    jar: CookieJar,
    method: &str,
) -> Result<(CookieJar, SignedIn), ApiError> {
    let mut tx = immediate(state).await?;
    let (token, signed_in) = sign_in_in(state, &mut tx, user, meta, &jar, method).await?;
    commit(tx).await?;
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
    let mut tx = immediate(&state).await?;
    sessions::revoke(&mut tx, &auth.session.id, now).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "auth.signout",
            Some(&auth.user),
            &meta,
            None,
            serde_json::json!({}),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    Ok((jar.add(cookies::removal()), StatusCode::NO_CONTENT))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use aio_ops_audit::LocalKey;
    use aio_ops_auth::{Role, lockout, users};
    use aio_ops_core::{Config, SystemClock};
    use axum_extra::extract::cookie::Cookie;

    use super::*;
    use crate::cookies::SESSION_COOKIE;

    struct Fixture {
        _dir: tempfile::TempDir,
        state: AppState,
        meta: ReqMeta,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let config = Config {
            public_url: "https://ops.example.com".parse().unwrap(),
            data_dir: dir.path().to_owned(),
            ..Config::default()
        };
        let state = AppState::new(config, db, key, Arc::new(SystemClock)).unwrap();
        let meta = ReqMeta {
            ip: "203.0.113.5".parse::<IpAddr>().unwrap(),
            user_agent: Some("test-agent".to_owned()),
        };
        Fixture {
            _dir: dir,
            state,
            meta,
        }
    }

    async fn user_with_session(state: &AppState, name: &str) -> (User, String) {
        let now = now_unix(&*state.clock);
        let mut c = state.db.acquire().await.unwrap();
        let u = users::create(&mut c, name, name, None, Role::Owner, now)
            .await
            .unwrap();
        let (token, _) = sessions::create(&mut c, &u.id, None, None, now)
            .await
            .unwrap();
        (u, token)
    }

    async fn lookup(state: &AppState, token: &str) -> Option<sessions::Session> {
        let now = now_unix(&*state.clock);
        let mut c = state.db.acquire().await.unwrap();
        sessions::lookup(&mut c, token, now, true).await.unwrap()
    }

    fn jar_with(token: &str) -> CookieJar {
        CookieJar::new().add(Cookie::new(SESSION_COOKIE, token.to_owned()))
    }

    #[tokio::test]
    async fn sign_in_revokes_a_foreign_session_and_issues_a_matching_one() {
        let f = fixture().await;
        let (alice, _) = user_with_session(&f.state, "alice").await;
        let (_, bobs_token) = user_with_session(&f.state, "bob").await;
        assert!(lookup(&f.state, &bobs_token).await.is_some());

        // Alice signs in on a browser that still holds Bob's live session.
        let (jar, signed_in) = sign_in(&f.state, &alice, &f.meta, jar_with(&bobs_token), "test")
            .await
            .unwrap();

        assert!(
            lookup(&f.state, &bobs_token).await.is_none(),
            "the old session must be revoked"
        );
        let cookie = jar.get(SESSION_COOKIE).unwrap();
        assert_ne!(cookie.value(), bobs_token);
        let fresh = lookup(&f.state, cookie.value()).await.unwrap();
        assert_eq!(fresh.user_id, alice.id);
        assert_eq!(signed_in.user.id, alice.id);
        assert_eq!(
            signed_in.csrf_token,
            csrf::token(&f.state.key, &fresh.id),
            "the csrf token belongs to the new session"
        );
        assert_eq!(fresh.ip.as_deref(), Some("203.0.113.5"));
        assert_eq!(fresh.user_agent.as_deref(), Some("test-agent"));
    }

    #[tokio::test]
    async fn sign_in_revokes_the_same_users_live_session() {
        let f = fixture().await;
        let (alice, old) = user_with_session(&f.state, "alice").await;
        assert!(lookup(&f.state, &old).await.is_some());

        let (jar, _) = sign_in(&f.state, &alice, &f.meta, jar_with(&old), "test")
            .await
            .unwrap();

        assert!(lookup(&f.state, &old).await.is_none());
        let cookie = jar.get(SESSION_COOKIE).unwrap();
        assert!(lookup(&f.state, cookie.value()).await.is_some());
    }

    #[tokio::test]
    async fn sign_in_with_a_stale_cookie_just_starts_a_session() {
        let f = fixture().await;
        let (alice, old) = user_with_session(&f.state, "alice").await;
        let now = now_unix(&*f.state.clock);
        let mut c = f.state.db.acquire().await.unwrap();
        let old_id = sessions::lookup(&mut c, &old, now, true)
            .await
            .unwrap()
            .unwrap()
            .id;
        sessions::revoke(&mut c, &old_id, now).await.unwrap();
        drop(c);

        let (jar, signed_in) = sign_in(&f.state, &alice, &f.meta, jar_with(&old), "test")
            .await
            .unwrap();
        let cookie = jar.get(SESSION_COOKIE).unwrap();
        let fresh = lookup(&f.state, cookie.value()).await.unwrap();
        assert_ne!(fresh.id, old_id);
        assert_eq!(signed_in.csrf_token, csrf::token(&f.state.key, &fresh.id));
        assert!(lookup(&f.state, &old).await.is_none());

        // No cookie at all works the same way.
        let (jar, _) = sign_in(&f.state, &alice, &f.meta, CookieJar::new(), "test")
            .await
            .unwrap();
        assert!(
            lookup(&f.state, jar.get(SESSION_COOKIE).unwrap().value())
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn sign_in_clears_the_user_lockout() {
        let f = fixture().await;
        let (alice, _) = user_with_session(&f.state, "alice").await;
        let now = now_unix(&*f.state.clock);
        let keys = lockout::password_keys("alice", f.meta.ip);
        let mut c = f.state.db.acquire().await.unwrap();
        for _ in 0..lockout::MAX_FAILURES {
            lockout::record_failure(&mut c, &keys, now).await.unwrap();
        }
        assert!(lockout::check(&mut c, &keys, now).await.is_err());
        drop(c);

        let _ = sign_in(&f.state, &alice, &f.meta, CookieJar::new(), "test")
            .await
            .unwrap();

        let mut c = f.state.db.acquire().await.unwrap();
        lockout::check(&mut c, &keys[..1], now).await.unwrap();
        // Only the user's key is forgiven; the IP key still counts.
        assert!(lockout::check(&mut c, &keys[1..], now).await.is_err());
    }
}
