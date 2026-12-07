// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The Vault store is installed in the hub, startup loads the unlock key and
//! starts the store, `vault.sealed` reaches the event sink, and the status and
//! system-credential endpoints answer without ever carrying a value.

mod common;
mod vault_support;

use std::sync::Arc;
use std::time::Duration;

use aio_ops_auth::Role;
use aio_ops_hub::Hub;
use aio_ops_observe_api::{Severity, kinds};
use aio_ops_secrets::{
    LocalSealedStore, OwnerKind, SecretStore, SecretValue, SystemSecretRef, VaultEvent, VaultState,
};
use aio_ops_server::{AppState, tasks};
use axum::http::StatusCode;
use serde_json::Value;
use tracing_subscriber::layer::SubscriberExt;

use common::acct::{self, Env};
use common::{FakeClock, peer};
use vault_support::{CaptureSink, LogCapture, hex, random_key, state_with_key, write_key};

fn env_of(st: AppState, dir: tempfile::TempDir) -> Env {
    let app = common::app(st.clone(), peer(acct::CLIENT));
    Env {
        _dir: dir,
        st,
        app,
        clock: FakeClock::new(),
    }
}

fn sys_ref(id: &str) -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::AlertChannel,
        owner_id: id.to_owned(),
        field: "secret_json".to_owned(),
    }
}

/// Stores `value` through `store` in one transaction.
async fn put(st: &AppState, store: &dyn SecretStore, r: &SystemSecretRef, value: &str) {
    let mut tx = st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    store
        .put_system(&mut tx, r, SecretValue::from_str(value), "test")
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn hub_serves_vault_store_not_stub() {
    let data = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let key = write_key(keys.path(), "uk", &random_key(), 0o600);
    let st = state_with_key(data.path(), Some(&key)).await;
    assert_eq!(st.hub.secrets().state(), VaultState::NotSetUp);
    tasks::startup(&st).await.unwrap();
    // The stub never leaves NotSetUp: only the Vault store moves on.
    assert_eq!(st.hub.secrets().state(), VaultState::NeedsRecoveryKit);
    assert_eq!(st.vault.store.state(), VaultState::NeedsRecoveryKit);

    let e = env_of(st, data);
    let owner = acct::add(&e, "alice", true, false, false, false).await;
    let (status, _, body) =
        acct::get_as(&e.app, "/api/vault/status", &acct::login(&e, &owner).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "needs_recovery_kit");
    assert_eq!(body["mode"], "auto");
    assert_eq!(body["sealed_reason"], Value::Null);
    assert_eq!(body["recovery_kit_at"], Value::Null);
    assert_eq!(body["system_on_stub"], false);
}

#[tokio::test]
async fn status_reports_reason_when_key_rejected() {
    let data = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let bytes = random_key();
    let key = write_key(keys.path(), "uk", &bytes, 0o644);
    let st = state_with_key(data.path(), Some(&key)).await;

    let logs = LogCapture::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(logs.clone()));
    tasks::startup(&st).await.unwrap();
    drop(_guard);
    let log = logs.joined();
    assert!(log.contains("TooOpen"), "{log}");
    assert!(!log.contains(&hex(&bytes)), "the key bytes reached the log");
    assert_eq!(st.vault.store.state(), VaultState::NotSetUp);

    let e = env_of(st, data);
    let owner = acct::add(&e, "alice", true, false, false, false).await;
    let (status, _, body) =
        acct::get_as(&e.app, "/api/vault/status", &acct::login(&e, &owner).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "not_set_up");
    assert_eq!(body["sealed_reason"], Value::Null);

    // Signed out: 401.
    let (status, _, _) = common::get(&e.app, "/api/vault/status").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn system_list_has_no_values_and_viewer_forbidden() {
    let data = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let key = write_key(keys.path(), "uk", &random_key(), 0o600);
    let st = state_with_key(data.path(), Some(&key)).await;
    // Values built at run time; none may come back.
    let moved = format!("moved-{}", hex(&random_key()));
    let stubbed = format!("stubbed-{}", hex(&random_key()));
    // Before startup (NotSetUp) the Vault store writes to the stub ...
    put(&st, &*st.vault.store, &sys_ref("ch-a"), &moved).await;
    tasks::startup(&st).await.unwrap();
    // ... the rewrap moved it under the system key; a row written straight to
    // the stub stays there.
    let stub = LocalSealedStore::new(st.key.clone(), st.db.clone());
    put(&st, &stub, &sys_ref("ch-b"), &stubbed).await;

    let e = env_of(st, data);
    let owner = acct::add(&e, "alice", true, false, false, false).await;
    let operator = acct::add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let viewer = acct::add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;

    for who in [&owner, &operator] {
        let (status, _, body) =
            acct::get_as(&e.app, "/api/vault/system", &acct::login(&e, who).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let text = body.to_string();
        assert!(!text.contains(&moved) && !text.contains(&stubbed), "{text}");
        let rows = body.as_array().unwrap();
        assert_eq!(rows.len(), 2, "{text}");
        let ids: Vec<&str> = rows
            .iter()
            .map(|r| r["owner_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["ch-a", "ch-b"]);
        for r in rows {
            let mut fields: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
            fields.sort_unstable();
            assert_eq!(fields, ["field", "owner_id", "owner_kind", "updated_at"]);
            assert_eq!(r["owner_kind"], "alert_channel");
            assert_eq!(r["field"], "secret_json");
            assert!(
                time::OffsetDateTime::parse(
                    r["updated_at"].as_str().unwrap(),
                    &time::format_description::well_known::Rfc3339
                )
                .is_ok()
            );
        }
    }

    let (status, _, body) =
        acct::get_as(&e.app, "/api/vault/system", &acct::login(&e, &viewer).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden");

    // A stub row is left, so the status says so.
    let (_, _, body) =
        acct::get_as(&e.app, "/api/vault/status", &acct::login(&e, &owner).await).await;
    assert_eq!(body["system_on_stub"], true);
}

#[tokio::test]
async fn vault_sealed_event_emitted_on_foreign_key() {
    let data = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let first = write_key(keys.path(), "uk1", &random_key(), 0o600);
    {
        let st = state_with_key(data.path(), Some(&first)).await;
        tasks::startup(&st).await.unwrap();
        assert_eq!(st.vault.store.state(), VaultState::NeedsRecoveryKit);
        st.db.close().await;
    }
    // The same database on a host with another key: sealed, not re-initialised.
    let foreign = write_key(keys.path(), "uk2", &random_key(), 0o600);
    let mut st = state_with_key(data.path(), Some(&foreign)).await;
    let sink = Arc::new(CaptureSink::default());
    let hub = Hub::new();
    hub.set_events(sink.clone()).unwrap();
    hub.set_secrets(st.vault.store.clone()).unwrap();
    hub.seal(Arc::new(LocalSealedStore::new(
        st.key.clone(),
        st.db.clone(),
    )));
    st.hub = hub;
    let e = env_of(st.clone(), data);
    let owner = acct::add(&e, "alice", true, false, false, false).await;
    let who = acct::login(&e, &owner).await;
    // Before startup a keyring already exists: sealed while starting, never
    // "not set up".
    let (_, _, body) = acct::get_as(&e.app, "/api/vault/status", &who).await;
    assert_eq!(body["state"], "sealed", "{body}");
    assert_eq!(body["sealed_reason"], "starting");

    tasks::startup(&st).await.unwrap();

    assert_eq!(st.hub.secrets().state(), VaultState::Sealed);
    let sealed: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|e| e.kind == "vault.sealed")
        .collect();
    assert_eq!(sealed.len(), 1, "{sealed:?}");
    assert_eq!(sealed[0].subject, "vault");
    assert_eq!(sealed[0].severity, Severity::Critical);
    assert_eq!(
        sealed[0].data,
        serde_json::json!({"reason": "wrong_unlock_key"})
    );

    // A later Sealed from the store goes through the hook to the same sink.
    st.vault.store.emit(VaultEvent::Sealed);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while sink
        .events()
        .iter()
        .filter(|e| e.kind == "vault.sealed")
        .count()
        < 2
    {
        assert!(tokio::time::Instant::now() < deadline, "hook never emitted");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let (status, _, body) = acct::get_as(&e.app, "/api/vault/status", &who).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "sealed");
    assert_eq!(body["sealed_reason"], "wrong_unlock_key");
}

#[test]
fn kinds_validate() {
    kinds::validate(kinds::vault::KINDS).unwrap();
    let got: Vec<_> = kinds::vault::KINDS
        .iter()
        .map(|k| (k.kind, k.default_severity))
        .collect();
    assert_eq!(
        got,
        [
            ("vault.sealed", Severity::Critical),
            ("secret.revealed", Severity::Info),
        ]
    );
    for k in kinds::vault::KINDS {
        assert!(kinds::is_registered(k.kind), "{}", k.kind);
    }
}
