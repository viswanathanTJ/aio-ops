// Owned by M3 vault (contracts §h). Other lanes: do not edit.

use std::{sync::Arc, time::Duration};

use aio_ops_audit::LocalKey;
use aio_ops_db::sqlx::{self, SqlitePool};
use aio_ops_secrets::{
    EnvTargetRef, LocalSealedStore, OwnerKind, SecretError, SecretStore, SecretValue, StubGroup,
    SystemSecretRef, VaultState,
};

async fn setup() -> (tempfile::TempDir, SqlitePool, LocalSealedStore) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
    let store = LocalSealedStore::new(key, pool.clone());
    (dir, pool, store)
}

fn r(owner_id: &str, field: &str) -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::BackupDestination,
        owner_id: owner_id.to_owned(),
        field: field.to_owned(),
    }
}

async fn put(pool: &SqlitePool, store: &LocalSealedStore, r: &SystemSecretRef, v: &str) -> u32 {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let ver = store
        .put_system(&mut tx, r, SecretValue::from_str(v), "system:test")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    ver
}

#[tokio::test]
async fn put_get_roundtrip_in_callers_tx() {
    let (_d, pool, store) = setup().await;
    let a = r("dest1", "password");
    {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        store
            .put_system(&mut tx, &a, SecretValue::from_str("hunter2"), "system:test")
            .await
            .unwrap();
        drop(tx);
    }
    assert!(!store.has_system(&a).await.unwrap());
    assert!(matches!(
        store.get_system(&a).await,
        Err(SecretError::NotFound)
    ));

    assert_eq!(put(&pool, &store, &a, "hunter2").await, 1);
    assert!(store.has_system(&a).await.unwrap());
    assert_eq!(store.get_system(&a).await.unwrap().expose(), b"hunter2");

    let row: (String, String) =
        sqlx::query_as("SELECT format, created_by FROM sealed_secrets WHERE owner_id = 'dest1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, ("stub/v1".to_owned(), "system:test".to_owned()));

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    store
        .delete_system(&mut tx, OwnerKind::BackupDestination, "dest1")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!store.has_system(&a).await.unwrap());
}

#[tokio::test]
async fn versions_keep_last_five() {
    let (_d, pool, store) = setup().await;
    let a = r("dest1", "secret_key");
    let other = r("dest1", "access_key");
    put(&pool, &store, &other, "keep-me").await;
    for n in 1..=7u32 {
        assert_eq!(put(&pool, &store, &a, &format!("v{n}")).await, n);
    }
    let versions: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM sealed_secrets WHERE owner_id = 'dest1' AND field = 'secret_key' \
         ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(versions, vec![3, 4, 5, 6, 7]);
    assert_eq!(store.get_system(&a).await.unwrap().expose(), b"v7");
    assert_eq!(store.get_system(&other).await.unwrap().expose(), b"keep-me");
}

#[tokio::test]
async fn aad_swap_fails() {
    let (_d, pool, store) = setup().await;
    let a = r("dest-a", "password");
    let b = r("dest-b", "password");
    put(&pool, &store, &a, "alpha").await;
    put(&pool, &store, &b, "bravo").await;
    sqlx::query(
        "UPDATE sealed_secrets SET sealed = \
         (SELECT sealed FROM sealed_secrets WHERE owner_id = 'dest-a') WHERE owner_id = 'dest-b'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        store.get_system(&b).await,
        Err(SecretError::Crypto)
    ));
    assert_eq!(store.get_system(&a).await.unwrap().expose(), b"alpha");
}

#[tokio::test]
async fn state_and_vault_methods() {
    let (_d, _pool, store) = setup().await;
    let store: Arc<dyn SecretStore> = Arc::new(store);
    assert_eq!(store.state(), VaultState::NotSetUp);
    assert!(store.system_available());
    let t = EnvTargetRef {
        app: "shop".into(),
        env: "prod".into(),
    };
    assert!(matches!(
        store.render_env(&t).await,
        Err(SecretError::NotSetUp)
    ));
    assert!(matches!(
        store.mark_applied(&t, 1, "system:test").await,
        Err(SecretError::NotSetUp)
    ));
    assert!(matches!(
        store.env_state(&t).await,
        Err(SecretError::NotSetUp)
    ));
    let mut rx = store.subscribe();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rx.recv())
            .await
            .is_err(),
        "the stub's event stream never yields"
    );
}

#[test]
fn owner_kind_strings_are_stable() {
    let all = [
        (OwnerKind::AlertChannel, "alert_channel"),
        (OwnerKind::BackupDestination, "backup_destination"),
        (OwnerKind::BackupDbCredential, "backup_db_credential"),
        (OwnerKind::BackupRepoKey, "backup_repo_key"),
        (OwnerKind::BackupOAuthApp, "backup_oauth_app"),
        (OwnerKind::Connector, "connector"),
        (OwnerKind::Registry, "registry"),
        (OwnerKind::DeployHook, "deploy_hook"),
        (OwnerKind::AcmeAccount, "acme_account"),
        (OwnerKind::DnsProvider, "dns_provider"),
    ];
    for (kind, s) in all {
        assert_eq!(kind.as_str(), s);
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            s,
            "serde matches as_str"
        );
        assert_eq!(
            serde_json::from_value::<OwnerKind>(serde_json::Value::from(s)).unwrap(),
            kind,
            "the stored form parses back"
        );
    }
}

#[test]
fn secret_value_debug_is_redacted() {
    let v = SecretValue::new(b"hunter2".to_vec());
    assert_eq!(v.expose(), b"hunter2");
    assert!(!format!("{v:?}").contains("hunter2"));
}

#[test]
fn owner_kind_parses_its_stored_form_only() {
    for k in OwnerKind::ALL {
        assert_eq!(k.as_str().parse::<OwnerKind>(), Ok(k));
    }
    assert!("Connector".parse::<OwnerKind>().is_err());
    assert!("".parse::<OwnerKind>().is_err());
    assert!("connector ".parse::<OwnerKind>().is_err());
}

#[tokio::test]
async fn migration_api_lists_opens_and_deletes_in_callers_tx() {
    let (_d, pool, store) = setup().await;
    let a = r("dest1", "password");
    let b = r("dest2", "password");
    put(&pool, &store, &a, "first-value").await;
    put(&pool, &store, &a, "second-value").await;
    put(&pool, &store, &b, "other-value").await;
    sqlx::query(
        "INSERT INTO sealed_secrets \
         (owner_kind, owner_id, field, version, sealed, format, created_at, created_by) \
         VALUES ('no_such_kind', 'x', 'y', 1, x'00', 'stub/v1', 1, 'system:test')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let mut c = pool.acquire().await.unwrap();
    let groups = LocalSealedStore::stub_groups(&mut c).await.unwrap();
    assert_eq!(groups.len(), 3);
    let refs: Vec<_> = groups.iter().filter_map(StubGroup::to_ref).collect();
    assert_eq!(refs, vec![a.clone(), b.clone()]);

    let versions = store.stub_versions(&mut c, &a).await.unwrap();
    let got: Vec<(u32, &[u8], &str)> = versions
        .iter()
        .map(|v| (v.version, v.value.expose(), v.created_by.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            (1, &b"first-value"[..], "system:test"),
            (2, &b"second-value"[..], "system:test")
        ]
    );
    assert_eq!(
        LocalSealedStore::stub_max_version(&mut c, &a)
            .await
            .unwrap(),
        Some(2)
    );
    assert_eq!(
        LocalSealedStore::stub_max_version(&mut c, &r("none", "password"))
            .await
            .unwrap(),
        None
    );
    drop(c);

    // A rolled-back delete leaves the rows.
    {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert_eq!(
            LocalSealedStore::delete_stub_group(&mut tx, &a)
                .await
                .unwrap(),
            2
        );
    }
    assert!(store.has_system(&a).await.unwrap());
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    LocalSealedStore::delete_stub_group(&mut tx, &a)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!store.has_system(&a).await.unwrap());
    assert!(store.has_system(&b).await.unwrap());

    // A row moved to another group does not open.
    sqlx::query("UPDATE sealed_secrets SET owner_id = 'dest3' WHERE owner_id = 'dest2'")
        .execute(&pool)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(matches!(
        store.stub_versions(&mut c, &r("dest3", "password")).await,
        Err(SecretError::Crypto)
    ));
}
