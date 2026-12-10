// Owned by M0d access (contracts §h, spec §16.2). Other lanes: do not edit.
//! The second sign-in step's answers (C2, C3): a ticket that is gone says
//! `ticket_expired` so the client starts again, and a wrong authenticator code
//! says how many tries are left.

mod common;

use std::sync::Arc;

use aio_ops_auth::totp::{self, TotpSecret};
use aio_ops_auth::{Role, recovery, users};
use aio_ops_db::sqlx;
use aio_ops_server::AppState;
use axum::Router;
use axum::http::StatusCode;
use common::{FakeClock, Reply, peer, post_json, state_with_clock};
use serde_json::json;
use tempfile::TempDir;

const URL: &str = "https://ops.example.com";
const CLIENT: &str = "203.0.113.5";
/// Built at run time so it never sits in the source as a literal secret.
fn password() -> String {
    ["correct", "horse", "battery", "staple"].join(" ")
}
/// Past the password-step ticket's five minutes.
const PAST_TICKET_TTL_S: i64 = 301;

struct Env {
    _dir: TempDir,
    st: AppState,
    app: Router,
    clock: Arc<FakeClock>,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), URL, clock.clone()).await;
    let app = common::app(st.clone(), peer(CLIENT));
    Env {
        _dir: dir,
        st,
        app,
        clock,
    }
}

impl Env {
    fn now(&self) -> i64 {
        self.st.clock.now().unix_timestamp()
    }
}

struct Acct {
    secret: TotpSecret,
    codes: Vec<String>,
}

/// `alice`, with a password, an authenticator app and recovery codes.
async fn alice(e: &Env) -> Acct {
    let now = e.now();
    let mut c = e.st.db.acquire().await.unwrap();
    let user = users::create(&mut c, "alice", "Alice", None, Role::Owner, now)
        .await
        .unwrap();
    let phc = e.st.passwords.hash(&password()).await.unwrap();
    users::set_password_hash(&mut c, &user.id, Some(&phc))
        .await
        .unwrap();
    let secret = TotpSecret::generate();
    users::set_totp(&mut c, &e.st.key, &user.id, &secret)
        .await
        .unwrap();
    drop(c);
    let codes = recovery::generate();
    recovery::replace(&e.st.db, &e.st.key, &user.id, &codes, now)
        .await
        .unwrap();
    Acct { secret, codes }
}

impl Acct {
    fn code(&self, e: &Env) -> String {
        totp::code_at(&self.secret, e.now())
    }

    /// A six-digit code that is not valid now or one step either side.
    fn wrong_code(&self, e: &Env) -> String {
        let valid: Vec<String> = [-30, 0, 30]
            .iter()
            .map(|d| totp::code_at(&self.secret, e.now() + d))
            .collect();
        ["000000", "000001"]
            .into_iter()
            .find(|c| !valid.iter().any(|v| v == c))
            .unwrap()
            .to_owned()
    }
}

async fn ticket(e: &Env) -> String {
    let (status, _, body) = post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "alice", "password": password()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["ticket"].as_str().unwrap().to_owned()
}

async fn totp_step(e: &Env, ticket: &str, code: &str) -> Reply {
    post_json(
        &e.app,
        "/api/auth/totp",
        None,
        None,
        &json!({"ticket": ticket, "code": code}),
    )
    .await
}

async fn recovery_step(e: &Env, ticket: Option<&str>, name: Option<&str>, code: &str) -> Reply {
    post_json(
        &e.app,
        "/api/auth/recovery",
        None,
        None,
        &json!({"ticket": ticket, "username": name, "code": code}),
    )
    .await
}

fn assert_ticket_expired(r: &Reply) {
    let (status, _, body) = r;
    assert_eq!(*status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "ticket_expired", "{body}");
    assert_eq!(body["message"], "Your sign-in timed out. Start again.");
}

async fn failures(e: &Env) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(SUM(count), 0) FROM auth_failures")
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn totp_with_an_expired_ticket_is_ticket_expired() {
    let e = env().await;
    let a = alice(&e).await;
    let t = ticket(&e).await;
    e.clock.advance(PAST_TICKET_TTL_S);
    assert_ticket_expired(&totp_step(&e, &t, &a.code(&e)).await);
    assert_eq!(failures(&e).await, 0, "a lost ticket is not a guess");
}

#[tokio::test]
async fn totp_with_an_unknown_ticket_is_ticket_expired() {
    let e = env().await;
    let a = alice(&e).await;
    assert_ticket_expired(&totp_step(&e, "not-a-ticket", &a.code(&e)).await);
    assert_eq!(failures(&e).await, 0);
}

#[tokio::test]
async fn totp_with_a_used_ticket_is_ticket_expired() {
    let e = env().await;
    let a = alice(&e).await;
    let t = ticket(&e).await;
    assert_eq!(totp_step(&e, &t, &a.code(&e)).await.0, StatusCode::OK);
    e.clock.advance(30);
    assert_ticket_expired(&totp_step(&e, &t, &a.code(&e)).await);
}

#[tokio::test]
async fn wrong_totp_code_says_how_many_tries_are_left() {
    let e = env().await;
    let a = alice(&e).await;
    let t = ticket(&e).await;
    let wrong = a.wrong_code(&e);
    for left in [
        "4 tries left.",
        "3 tries left.",
        "2 tries left.",
        "1 try left.",
    ] {
        let (status, _, body) = totp_step(&e, &t, &wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "unauthorized", "{body}");
        assert_eq!(body["message"], format!("That didn't match. {left}"));
    }
    let (status, _, body) = totp_step(&e, &t, &wrong).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "locked");
}

#[tokio::test]
async fn password_failures_shrink_the_totp_count() {
    let e = env().await;
    let a = alice(&e).await;
    let (status, _, _) = post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "alice", "password": "not the password"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let t = ticket(&e).await;
    let (_, _, body) = totp_step(&e, &t, &a.wrong_code(&e)).await;
    assert_eq!(body["message"], "That didn't match. 3 tries left.");
}

#[tokio::test]
async fn recovery_with_an_expired_ticket_is_ticket_expired() {
    let e = env().await;
    let a = alice(&e).await;
    let t = ticket(&e).await;
    e.clock.advance(PAST_TICKET_TTL_S);
    assert_ticket_expired(&recovery_step(&e, Some(&t), None, &a.codes[0]).await);
}

#[tokio::test]
async fn recovery_with_a_valid_ticket_and_wrong_code_is_unchanged() {
    let e = env().await;
    alice(&e).await;
    let t = ticket(&e).await;
    let (status, _, body) = recovery_step(&e, Some(&t), None, "AAAA-AAAA-AAAA").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "unauthorized", "{body}");
}

#[tokio::test]
async fn recovery_by_username_without_a_ticket_is_unchanged() {
    let e = env().await;
    let a = alice(&e).await;
    let (status, _, body) = recovery_step(&e, None, Some("bob"), &a.codes[0]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "unauthorized", "{body}");
    let (status, _, body) = recovery_step(&e, None, Some("alice"), &a.codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
