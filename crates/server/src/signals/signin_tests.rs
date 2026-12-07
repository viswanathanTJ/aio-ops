// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! `signals::signed_in` reaches the observe callback exactly once for each
//! way a session starts: finishing setup, finishing an invite and a normal
//! passkey sign-in. The flows run over HTTP with the integration-test
//! harness, compiled into the crate's own tests so the frozen
//! `signals::test_hook` counter is visible. The flows are the access lane's,
//! so the lane keeps these tests in step when it changes them.

#[path = "../../tests/common/mod.rs"]
mod common;

use std::time::Duration;

use aio_ops_auth::{setup, users};
use aio_ops_db::sqlx;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::acct::{self, Env, add, login_sudo};
use common::{FakeClock, Reply, peer, post_json, send, state_with_clock};
use serde_json::{Value, json};
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::{AllowCredentials, PublicKeyCredential, RequestChallengeResponse};

use super::test_hook;

/// The callback runs on its own task: wait (bounded) until it has run, then
/// give any second, wrong call the same chance to land before counting.
async fn settled_signins(user_id: &str) -> usize {
    for _ in 0..400 {
        if test_hook::signin_count(user_id) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    test_hook::signin_count(user_id)
}

async fn user_id(db: &sqlx::SqlitePool, username: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(db)
        .await
        .unwrap()
}

fn with_header(method: Method, uri: &str, name: &str, value: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn setup_finish_signals_one_signin() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), acct::URL, clock).await;
    let token = setup::issue_token(&st.db, st.clock.now().unix_timestamp())
        .await
        .unwrap();
    let app = common::app(st.clone(), peer(acct::CLIENT));
    let post = |uri: &str, body: Value| {
        send(
            &app,
            with_header(Method::POST, uri, "x-setup-token", &token, &body),
        )
    };

    let (status, _, b) = post(
        "/api/setup/owner",
        json!({"username": "owner", "display_name": "Owner", "email": "owner@example.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let (status, _, start) = post("/api/setup/passkey/start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(st.config.public_url.clone(), ccr)
        .unwrap();
    let (status, _, b) = post(
        "/api/setup/passkey/finish",
        json!({"challenge_id": start["challenge_id"], "credential": cred, "name": "Laptop"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let (status, _, b) = post("/api/setup/recovery/generate", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    for step in ["ack", "kit-downloaded"] {
        let (status, _, b) = post(&format!("/api/setup/recovery/{step}"), json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{step}: {b}");
    }
    let (status, _, b) = post("/api/setup/allowlist", json!({"decision": "skipped"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let (status, _, b) = post("/api/setup/finish", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");

    let owner = user_id(&st.db, "owner").await;
    assert_eq!(settled_signins(&owner).await, 1);
}

#[tokio::test]
async fn invite_finish_signals_one_signin() {
    let e = acct::env().await;
    let owner = add(&e, "owner", false, false, false, false).await;
    let who = login_sudo(&e, &owner).await;
    let (status, _, b) =
        acct::post(&e.app, "/api/invites", &who, json!({"role": "operator"})).await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    let token = b["link"]
        .as_str()
        .unwrap()
        .split("token=")
        .nth(1)
        .unwrap()
        .to_owned();
    let call = |uri: &str, body: Value| {
        send(
            &e.app,
            with_header(
                Method::POST,
                &format!("/api/invite/{uri}"),
                "x-invite-token",
                &token,
                &body,
            ),
        )
    };

    let (status, _, b) = call(
        "claim",
        json!({"username": "newbie", "display_name": "Newbie"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    let (status, _, start) = call("passkey/start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let (status, _, b) = call(
        "passkey/finish",
        json!({"challenge_id": start["challenge_id"], "credential": cred, "name": "Laptop"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let (status, _, b) = call("finish", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");

    let newbie = user_id(&e.st.db, "newbie").await;
    assert_eq!(settled_signins(&newbie).await, 1);
    assert_eq!(settled_signins(&owner.id).await, 0, "the inviter");
}

/// Answers a passkey challenge the way a browser does for a discoverable
/// credential (SoftPasskey cannot discover, so the credential is named and
/// the user handle a resident key returns is attached).
fn passkey_assertion(e: &Env, a: &mut acct::Acct, options: &Value) -> Value {
    let mut rcr: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
    rcr.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".to_owned(),
        id: serde_json::from_value(a.raw_id.clone().unwrap()).unwrap(),
        transports: None,
    }];
    let mut cred: PublicKeyCredential = a
        .passkey
        .as_mut()
        .unwrap()
        .do_authentication(e.st.config.public_url.clone(), rcr)
        .unwrap();
    let handle = users::user_handle(&a.id).unwrap();
    cred.response.user_handle = Some(handle.as_bytes().to_vec());
    serde_json::to_value(&cred).unwrap()
}

async fn passkey_signin(app: &Router, e: &Env, a: &mut acct::Acct) -> Reply {
    let (status, _, start) =
        post_json(app, "/api/auth/passkey/start", None, None, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = passkey_assertion(e, a, &start["options"]);
    post_json(
        app,
        "/api/auth/passkey/finish",
        None,
        None,
        &json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await
}

#[tokio::test]
async fn passkey_signin_signals_one_signin() {
    let e = acct::env().await;
    let mut a = add(&e, "keyholder", false, false, true, false).await;
    assert_eq!(
        settled_signins(&a.id).await,
        0,
        "creating a user is no sign-in"
    );
    let (status, _, b) = passkey_signin(&e.app, &e, &mut a).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(settled_signins(&a.id).await, 1);
}
