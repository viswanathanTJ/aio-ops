// Owned by M0d access (contracts §h, spec §16.2). Other lanes: do not edit.
//! The five-screen setup (spec §6): finishing saves the setup IP silently in
//! `settings['access.setup_ip']`, writes no allowlist row and leaves the IP
//! layer off; the dropped M0 steps are gone.

mod common;

use aio_ops_auth::setup;
use aio_ops_db::sqlx;
use aio_ops_server::AppState;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{FakeClock, Reply, config, peer, send, state_with_config};
use serde_json::{Value, json};
use tempfile::TempDir;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::CreationChallengeResponse;

const URL: &str = "https://ops.example.com";
/// The reverse proxy in front of the panel.
const PROXY: &str = "127.0.0.1";
/// The visitor's address, as the trusted proxy passes it on.
const VISITOR: &str = "203.0.113.7";
/// Some other network, which an allowlist row for `VISITOR` would shut out.
const ELSEWHERE: &str = "198.51.100.9";

struct Env {
    _dir: TempDir,
    st: AppState,
    app: Router,
    token: String,
    /// `X-Forwarded-For` sent with every setup request, if any.
    xff: Option<&'static str>,
    key: SoftPasskey,
}

/// A fresh install behind a trusted proxy on loopback.
async fn env(xff: Option<&'static str>) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path(), URL);
    cfg.trusted_proxies = vec![format!("{PROXY}/32").parse().unwrap()];
    let st = state_with_config(cfg, FakeClock::new()).await;
    let now = st.clock.now().unix_timestamp();
    let token = setup::issue_token(&st.db, now).await.unwrap();
    let app = common::app(st.clone(), peer(PROXY));
    Env {
        _dir: dir,
        st,
        app,
        token,
        xff,
        key: SoftPasskey::new(true),
    }
}

fn req(e: &Env, method: Method, uri: &str, body: Option<&Value>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-setup-token", &e.token);
    if let Some(ip) = e.xff {
        b = b.header("x-forwarded-for", ip);
    }
    match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap()
}

async fn post(e: &Env, uri: &str, body: Value) -> Reply {
    send(&e.app, req(e, Method::POST, uri, Some(&body))).await
}

async fn state_of(e: &Env) -> Value {
    let (status, _, body) = send(&e.app, req(e, Method::GET, "/api/setup/state", None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn owner(e: &Env) {
    let (status, _, body) = post(
        e,
        "/api/setup/owner",
        json!({"username": "owner", "display_name": "Ada Owner"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn add_passkey(e: &mut Env) {
    let (status, _, start) = post(e, "/api/setup/passkey/start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let options: CreationChallengeResponse =
        serde_json::from_value(start["options"].clone()).unwrap();
    let credential = e
        .key
        .do_registration(e.st.config.public_url.clone(), options)
        .unwrap();
    let (status, _, body) = post(
        e,
        "/api/setup/passkey/finish",
        json!({"challenge_id": start["challenge_id"], "credential": credential, "name": "Phone"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn step(e: &Env, path: &str, want: StatusCode) {
    let (status, _, body) = post(e, path, json!({})).await;
    assert_eq!(status, want, "{path}: {body}");
}

/// Owner, passkey, recovery generated, acknowledged and the kit downloaded.
async fn ready(e: &mut Env) {
    owner(e).await;
    add_passkey(e).await;
    step(e, "/api/setup/recovery/generate", StatusCode::OK).await;
    step(e, "/api/setup/recovery/ack", StatusCode::NO_CONTENT).await;
    step(
        e,
        "/api/setup/recovery/kit-downloaded",
        StatusCode::NO_CONTENT,
    )
    .await;
}

async fn finish(e: &Env) -> Reply {
    post(e, "/api/setup/finish", json!({})).await
}

async fn setting(st: &AppState, key: &str) -> Option<Value> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&st.db)
        .await
        .unwrap();
    raw.map(|r| serde_json::from_str(&r).unwrap())
}

async fn allowlist_rows(st: &AppState) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM allowlist")
        .fetch_one(&st.db)
        .await
        .unwrap()
}

async fn completed_summary(st: &AppState) -> Value {
    let raw: String =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'setup.completed'")
            .fetch_one(&st.db)
            .await
            .unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[tokio::test]
async fn finish_parks_setup_ip_and_allowlist_empty() {
    let mut e = env(Some(VISITOR)).await;
    let s = state_of(&e).await;
    assert_eq!(
        (s["client_ip"].clone(), s["client_ip_is_proxy"].clone()),
        (json!(VISITOR), json!(false))
    );
    ready(&mut e).await;
    let (status, headers, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["setup_ip"], VISITOR);
    assert_eq!(body["user"]["username"], "owner");

    let saved = setting(&e.st, "access.setup_ip")
        .await
        .expect("setup IP saved");
    assert_eq!(saved["ip"], VISITOR);
    assert_eq!(saved["saved_at"], e.st.clock.now().unix_timestamp());
    assert_eq!(allowlist_rows(&e.st).await, 0, "no allowlist row in M0d-2");
    assert_eq!(
        setting(&e.st, "access.ip_layer").await,
        None,
        "the layer stays off"
    );
    assert_eq!(
        completed_summary(&e.st).await,
        json!({"setup_ip_saved": true})
    );

    // No lockout: another network still reaches the panel, signed in or not.
    let cookie = headers[header::SET_COOKIE].to_str().unwrap();
    let pair = cookie.split(';').next().unwrap();
    for (uri, with_cookie) in [("/api/health", false), ("/api/session", true)] {
        let mut b = Request::get(uri).header("x-forwarded-for", ELSEWHERE);
        if with_cookie {
            b = b.header(header::COOKIE, pair);
        }
        let (status, _, body) = send(&e.app, b.body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        assert_ne!(body["error"], "ip_blocked", "{uri}");
    }
}

#[tokio::test]
async fn finish_behind_proxy_saves_nothing() {
    let mut e = env(None).await;
    let s = state_of(&e).await;
    assert_eq!(s["client_ip_is_proxy"], true);
    ready(&mut e).await;
    let (status, _, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["setup_ip"], Value::Null);
    assert_eq!(setting(&e.st, "access.setup_ip").await, None);
    assert_eq!(allowlist_rows(&e.st).await, 0);
    assert_eq!(
        completed_summary(&e.st).await,
        json!({"setup_ip_saved": false})
    );
}

#[tokio::test]
async fn finish_needs_passkey_recovery_ack_kit() {
    let mut e = env(Some(VISITOR)).await;
    let refused = async |e: &Env| {
        assert_eq!(state_of(e).await["can_finish"], false);
        let (status, _, body) = finish(e).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "conflict");
    };
    refused(&e).await;
    owner(&e).await;
    refused(&e).await;
    add_passkey(&mut e).await;
    refused(&e).await;
    step(&e, "/api/setup/recovery/generate", StatusCode::OK).await;
    refused(&e).await;
    step(&e, "/api/setup/recovery/ack", StatusCode::NO_CONTENT).await;
    refused(&e).await;
    step(
        &e,
        "/api/setup/recovery/kit-downloaded",
        StatusCode::NO_CONTENT,
    )
    .await;
    let s = state_of(&e).await;
    assert_eq!(s["can_finish"], true, "no allowlist step any more");
    for gone in ["allowlist_decision", "totp_enabled", "password_set"] {
        assert!(s.get(gone).is_none(), "{gone} still in the state");
    }
    let (status, _, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn removed_setup_endpoints_are_404() {
    let e = env(Some(VISITOR)).await;
    owner(&e).await;
    for path in [
        "/api/setup/allowlist",
        "/api/setup/password",
        "/api/setup/totp/start",
        "/api/setup/totp/confirm",
    ] {
        // With a valid token, exactly the answer of a route that never existed.
        let unknown = post(&e, "/api/nope", json!({"decision": "skipped"})).await;
        let (status, headers, body) = post(&e, path, json!({"decision": "skipped"})).await;
        assert_eq!((status, &body), (unknown.0, &unknown.2), "{path}");
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/json", "{path}");
        assert_eq!(body["error"], "not_found", "{path}");
    }
    let spec = aio_ops_server::openapi_json();
    for path in ["allowlist", "totp/start", "totp/confirm", "password"] {
        assert!(
            !spec.contains(&format!("\"/api/setup/{path}\"")),
            "{path} still documented"
        );
    }
}

#[tokio::test]
async fn resume_from_v002_progress() {
    let mut e = env(Some(VISITOR)).await;
    // A v0.0.2 wizard recorded an allowlist decision; nothing reads it now.
    sqlx::query("UPDATE setup_state SET allowlist_decision = 'skipped' WHERE id = 1")
        .execute(&e.st.db)
        .await
        .unwrap();
    ready(&mut e).await;
    assert_eq!(state_of(&e).await["can_finish"], true);
    let owner_id: String = sqlx::query_scalar("SELECT owner_user_id FROM setup_state WHERE id = 1")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    let mut c = e.st.db.acquire().await.unwrap();
    assert!(setup::can_finish(&mut c, &owner_id).await.unwrap());
    drop(c);
    let (status, _, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn failed_finish_saves_no_setup_ip() {
    let mut e = env(Some(VISITOR)).await;
    ready(&mut e).await;
    // `setup.completed` and the setup IP are written before the sign-in row;
    // failing that row must take the setup IP back with the rest.
    common::block_signin_audit(&e.st.db).await;
    let (status, headers, _) = finish(&e).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!headers.contains_key(header::SET_COOKIE));
    common::unblock_audit(&e.st.db).await;
    assert_eq!(setting(&e.st, "access.setup_ip").await, None);
    assert_eq!(allowlist_rows(&e.st).await, 0);
    let (status, _, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        setting(&e.st, "access.setup_ip").await.unwrap()["ip"],
        VISITOR
    );
}
