//! The `RequireSecrets` and `RequireSecretsIfVault` stub extractors. The test
//! routes exist only in this file (Ruling R2); production mounts none.

mod common;

use aio_ops_server::extract::{RequireSecrets, RequireSecretsIfVault};
use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use common::acct::{CLIENT, Env, add, env, login, login_sudo, post as post_as};
use common::{peer, probe_app};
use serde_json::json;

async fn behind_secrets(_: RequireSecrets) -> &'static str {
    "ok"
}

async fn behind_secrets_if_vault(_: RequireSecretsIfVault) -> &'static str {
    "ok"
}

fn test_app(e: &Env) -> Router {
    probe_app(
        e.st.clone(),
        peer(CLIENT),
        Router::new()
            .route("/t/secrets", post(behind_secrets))
            .route("/t/secrets-if-vault", post(behind_secrets_if_vault)),
    )
}

#[tokio::test]
async fn require_secrets_is_not_available_even_with_sudo() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let app = test_app(&e);
    for who in [login(&e, &a).await, login_sudo(&e, &a).await] {
        let (status, _, body) = post_as(&app, "/t/secrets", &who, json!({})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            json!({
                "error": "not_available",
                "message": "Available once the Vault module is installed."
            })
        );
    }
}

#[tokio::test]
async fn require_secrets_if_vault_needs_sudo_while_the_vault_is_not_set_up() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let app = test_app(&e);

    let (status, _, body) =
        post_as(&app, "/t/secrets-if-vault", &login(&e, &a).await, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");

    let (status, ..) = post_as(
        &app,
        "/t/secrets-if-vault",
        &login_sudo(&e, &a).await,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn both_need_a_session() {
    let e = env().await;
    let app = test_app(&e);
    for uri in ["/t/secrets", "/t/secrets-if-vault"] {
        let (status, _, body) = common::post_json(&app, uri, None, None, &json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(body["error"], "unauthorized", "{uri}");
    }
}
