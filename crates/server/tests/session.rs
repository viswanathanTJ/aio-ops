//! Session cookie, CSRF, auth extractors and the session API.

mod common;

use aio_ops_auth::sessions::{self, StepUp};
use aio_ops_auth::{Role, csrf, users};
use aio_ops_server::AppState;
use aio_ops_server::extract::{RequireOwner, RequireSudo};
use axum::http::{Method, StatusCode, header};
use axum::routing::post;
use axum::{Router, http::HeaderMap};
use common::{get, peer, probe_app, request, send, state};
use serde_json::Value;

const URL: &str = "https://ops.example.com";

struct Seeded {
    cookie: String,
    csrf: String,
    session_id: String,
}

async fn seed(state: &AppState, username: &str, role: Role) -> Seeded {
    let now = state.clock.now().unix_timestamp();
    let mut c = state.db.acquire().await.unwrap();
    let u = users::create(&mut c, username, "Test User", None, role, now)
        .await
        .unwrap();
    let (token, s) = sessions::create(&mut c, &u.id, Some("192.0.2.1"), Some("ua"), now)
        .await
        .unwrap();
    Seeded {
        cookie: format!("aio_session={token}"),
        csrf: csrf::token(&state.key, &s.id),
        session_id: s.id,
    }
}

fn set_cookie(h: &HeaderMap) -> String {
    h.get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn fixture() -> (tempfile::TempDir, AppState, Router, Seeded) {
    let dir = tempfile::tempdir().unwrap();
    let st = state(dir.path(), URL).await;
    let s = seed(&st, "owner", Role::Owner).await;
    let app = common::app(st.clone(), peer("203.0.113.5"));
    (dir, st, app, s)
}

#[tokio::test]
async fn session_info_with_cookie() {
    let (_d, _st, app, s) = fixture().await;
    let (status, _, body) = send(
        &app,
        request(Method::GET, "/api/session", Some(&s.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["username"], "owner");
    assert_eq!(body["user"]["role"], "owner");
    assert_eq!(body["csrf_token"], s.csrf);
    assert_eq!(body["sudo_until"], Value::Null);
    assert_eq!(body["passkey_count"], 0);
    assert_eq!(body["recovery_codes_left"], 0);
    assert_eq!(body["totp_enabled"], false);
    assert_eq!(body["has_password"], false);
}

#[tokio::test]
async fn session_401_without_cookie() {
    let (_d, _st, app, _s) = fixture().await;
    let (status, _, body) = get(&app, "/api/session").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test]
async fn logout_requires_csrf() {
    let (_d, _st, app, s) = fixture().await;
    let (status, _, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            Some(&s.cookie),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden");
    assert_eq!(body["message"], "CSRF token missing or wrong.");

    let (status, _, _) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            Some(&s.cookie),
            Some("wrong"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, headers, _) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            Some(&s.cookie),
            Some(&s.csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let sc = set_cookie(&headers);
    assert!(
        sc.starts_with("aio_session=;") || sc.contains("aio_session=;"),
        "{sc}"
    );
    assert!(sc.contains("Max-Age=0"), "{sc}");

    let (status, _, _) = send(
        &app,
        request(Method::GET, "/api/session", Some(&s.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn stale_cookie_skips_csrf() {
    let (_d, st, app, s) = fixture().await;
    let now = st.clock.now().unix_timestamp();
    let mut c = st.db.acquire().await.unwrap();
    sessions::revoke(&mut c, &s.session_id, now).await.unwrap();
    let (status, _, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            Some(&s.cookie),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test]
async fn head_and_options_skip_csrf() {
    let (_d, _st, app, s) = fixture().await;
    // A live session and no CSRF token: safe methods are never asked for one.
    let (status, _, _) = send(
        &app,
        request(Method::HEAD, "/api/session", Some(&s.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(
        &app,
        request(Method::OPTIONS, "/api/session", Some(&s.cookie), None, None),
    )
    .await;
    // The route has no OPTIONS handler (405), but the CSRF layer did not answer.
    assert_ne!(status, StatusCode::FORBIDDEN, "{body}");
    // A state-changing method on the same session still needs the token.
    let (status, _, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            Some(&s.cookie),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden");
}

#[tokio::test]
async fn require_sudo_probe() {
    let dir = tempfile::tempdir().unwrap();
    let st = state(dir.path(), URL).await;
    let s = seed(&st, "owner", Role::Owner).await;
    let app = probe_app(
        st.clone(),
        peer("203.0.113.5"),
        Router::new().route(
            "/p",
            post(|_: RequireSudo| async { StatusCode::NO_CONTENT }),
        ),
    );
    let (status, _, body) = send(
        &app,
        request(Method::POST, "/p", Some(&s.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");

    let now = st.clock.now().unix_timestamp();
    let mut c = st.db.acquire().await.unwrap();
    sessions::grant(&mut c, &s.session_id, StepUp::Sudo, now)
        .await
        .unwrap();
    let (status, _, _) = send(
        &app,
        request(Method::POST, "/p", Some(&s.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // No cookie at all is a plain 401.
    let (status, _, body) = send(&app, request(Method::POST, "/p", None, None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test]
async fn require_owner_probe() {
    let dir = tempfile::tempdir().unwrap();
    let st = state(dir.path(), URL).await;
    let viewer = seed(&st, "viewer", Role::Viewer).await;
    let owner = seed(&st, "boss", Role::Owner).await;
    let app = probe_app(
        st,
        peer("203.0.113.5"),
        Router::new().route(
            "/p",
            post(|_: RequireOwner| async { StatusCode::NO_CONTENT }),
        ),
    );
    let (status, _, body) = send(
        &app,
        request(Method::POST, "/p", Some(&viewer.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden");
    assert_eq!(body["message"], "Only an owner can do this.");
    let (status, _, _) = send(
        &app,
        request(Method::POST, "/p", Some(&owner.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn logout_audit_failure_keeps_the_session() {
    let (_d, st, app, s) = fixture().await;
    common::block_audit(&st.db).await;
    let (status, headers, _) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            Some(&s.cookie),
            Some(&s.csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!set_cookie(&headers).contains("Max-Age=0"));
    common::unblock_audit(&st.db).await;
    let (status, ..) = send(
        &app,
        request(Method::GET, "/api/session", Some(&s.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
