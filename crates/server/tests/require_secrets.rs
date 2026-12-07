// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The `RequireSecrets` and `RequireSecretsIfVault` stub extractors. The test
//! routes exist only in this file (Ruling R2); production mounts none.

mod common;

use std::sync::Arc;

use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_hub::Hub;
use aio_ops_secrets::{
    EnvTargetRef, EnvTargetState, LocalSealedStore, OwnerKind, RenderReceipt, SecretError,
    SecretStore, SecretValue, SystemSecretRef, VaultEvent, VaultState,
};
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

/// The stub store, but reporting a vault in `state` (as M3a's store will).
struct VaultIn {
    state: VaultState,
    inner: LocalSealedStore,
}

#[async_trait::async_trait]
impl SecretStore for VaultIn {
    fn state(&self) -> VaultState {
        self.state
    }
    fn system_available(&self) -> bool {
        self.inner.system_available()
    }
    async fn put_system(
        &self,
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
        v: SecretValue,
        created_by: &str,
    ) -> Result<u32, SecretError> {
        self.inner.put_system(db, r, v, created_by).await
    }
    async fn get_system(&self, r: &SystemSecretRef) -> Result<SecretValue, SecretError> {
        self.inner.get_system(r).await
    }
    async fn delete_system(
        &self,
        db: &mut SqliteConnection,
        owner_kind: OwnerKind,
        owner_id: &str,
    ) -> Result<(), SecretError> {
        self.inner.delete_system(db, owner_kind, owner_id).await
    }
    async fn has_system(&self, r: &SystemSecretRef) -> Result<bool, SecretError> {
        self.inner.has_system(r).await
    }
    async fn render_env(&self, target: &EnvTargetRef) -> Result<RenderReceipt, SecretError> {
        self.inner.render_env(target).await
    }
    async fn mark_applied(
        &self,
        target: &EnvTargetRef,
        r#gen: u64,
        by: &str,
    ) -> Result<(), SecretError> {
        self.inner.mark_applied(target, r#gen, by).await
    }
    async fn env_state(&self, target: &EnvTargetRef) -> Result<EnvTargetState, SecretError> {
        self.inner.env_state(target).await
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<VaultEvent> {
        self.inner.subscribe()
    }
}

/// Until M3a builds the step-up, a vault in any state but `NotSetUp` is 503,
/// never a panic, and only after the sudo check.
#[tokio::test]
async fn require_secrets_if_vault_is_not_available_once_a_vault_exists() {
    for state in [
        VaultState::NeedsRecoveryKit,
        VaultState::Sealed,
        VaultState::Unlocked,
    ] {
        let mut e = env().await;
        let hub = Hub::new();
        let stub = || LocalSealedStore::new(e.st.key.clone(), e.st.db.clone());
        hub.set_secrets(Arc::new(VaultIn {
            state,
            inner: stub(),
        }))
        .unwrap();
        hub.seal(Arc::new(stub()));
        e.st.hub = hub;
        let a = add(&e, "alice", true, true, false, false).await;
        let app = test_app(&e);

        let (status, _, body) =
            post_as(&app, "/t/secrets-if-vault", &login(&e, &a).await, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{state:?}");
        assert_eq!(body["error"], "sudo_required", "{state:?}");

        let (status, _, body) = post_as(
            &app,
            "/t/secrets-if-vault",
            &login_sudo(&e, &a).await,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{state:?}");
        assert_eq!(body["error"], "not_available", "{state:?}");
    }
}
