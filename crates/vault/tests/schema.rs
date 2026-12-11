// Owned by M3 vault (contracts §h). Other lanes: do not edit.

use aio_ops_db::sqlx::{self, SqliteConnection, SqlitePool};
use aio_ops_vault::repo::{
    imports, keyring,
    keyring::{KeyKindTag, Slot},
    keys,
    keys::KeyRow,
    meta, projects,
    projects::{EnvRow, ProjectRow},
    system,
    system::SysRow,
    values,
    values::NewValue,
};

async fn db() -> (tempfile::TempDir, SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    (dir, pool)
}

fn id() -> String {
    // Fixed-width test ids; the repositories treat ids as opaque text.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!(
        "id{:024}",
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

async fn project(c: &mut SqliteConnection, slug: &str) -> ProjectRow {
    let p = ProjectRow {
        id: id(),
        slug: slug.to_owned(),
        name: "Shop".to_owned(),
        kind: "server_app".to_owned(),
        app_ref: None,
        policy: r#"{"operator_write_envs":["development"],"cli_prod_requires_sudo":true}"#
            .to_owned(),
        created_at: 100,
        archived_at: None,
    };
    projects::insert(c, &p).await.unwrap();
    p
}

fn key(project_id: &str, name: &str, exposure: &str) -> KeyRow {
    KeyRow {
        id: id(),
        project_id: project_id.to_owned(),
        name: name.to_owned(),
        kind: "secret".to_owned(),
        exposure: exposure.to_owned(),
        revealable: false,
        rotate_after_days: Some(365),
        note: None,
        created_at: 100,
        created_by: "user:test".to_owned(),
        deleted_at: None,
    }
}

fn value(key_id: &str, env_id: Option<&str>, version: u32) -> NewValue {
    NewValue {
        id: id(),
        key_id: key_id.to_owned(),
        env_id: env_id.map(str::to_owned),
        version,
        ciphertext: vec![1, 2, 3],
        wrapped_dek: vec![4, 5, 6],
        mk_id: "mk1".to_owned(),
        fp: vec![7; 8],
        is_empty: false,
        is_placeholder: false,
        tombstone: false,
        source: "ui".to_owned(),
        restored_from_version: None,
        created_at: 200 + i64::from(version),
        created_by: "user:test".to_owned(),
    }
}

async fn insert_target(
    c: &mut SqliteConnection,
    project_id: &str,
    env_id: &str,
    kind: &str,
) -> String {
    let tid = id();
    sqlx::query("INSERT INTO vault_targets (id, project_id, env_id, kind, name, delivery, created_at) VALUES (?, ?, ?, ?, 't', '{}', 1)")
        .bind(&tid)
        .bind(project_id)
        .bind(env_id)
        .bind(kind)
        .execute(c)
        .await
        .unwrap();
    tid
}

async fn assign(
    c: &mut SqliteConnection,
    key_id: &str,
    target_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO vault_key_targets (key_id, target_id, delivery) VALUES (?, ?, 'env')")
        .bind(key_id)
        .bind(target_id)
        .execute(c)
        .await
        .map(|_| ())
}

async fn dev_env(c: &mut SqliteConnection, project_id: &str) -> EnvRow {
    let e = EnvRow {
        id: id(),
        project_id: project_id.to_owned(),
        slug: "development".to_owned(),
        position: 0,
    };
    projects::environments::insert(c, &e).await.unwrap();
    e
}

#[tokio::test]
async fn migration_applies_after_0004() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'vault_%' ORDER BY name",
    )
    .fetch_all(&mut *c)
    .await
    .unwrap();
    assert_eq!(
        tables,
        [
            "vault_environments",
            "vault_imports",
            "vault_key_targets",
            "vault_keyring",
            "vault_keys",
            "vault_meta",
            "vault_projects",
            "vault_system_secrets",
            "vault_targets",
            "vault_values"
        ]
    );
    let v: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY installed_on, version")
            .fetch_all(&mut *c)
            .await
            .unwrap();
    let pos = |n: i64| {
        v.iter()
            .position(|x| *x == n)
            .unwrap_or_else(|| panic!("{n} missing in {v:?}"))
    };
    assert!(pos(4) < pos(3101), "3101 applies after 0004: {v:?}");
    let days: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='vault.rotation_default_days'")
            .fetch_one(&mut *c)
            .await
            .unwrap();
    assert_eq!(days, "365");
    let alert: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='vault.reveal_alert'")
            .fetch_one(&mut *c)
            .await
            .unwrap();
    assert_eq!(alert, "true");
    // OwnerKind values outside the spec's short list must fit.
    system::insert(&mut c, &sys("backup_oauth_app", "o1", "token", 1))
        .await
        .unwrap();
}

#[tokio::test]
async fn trigger_refuses_server_only_key_on_client_target() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let e = dev_env(&mut c, &p.id).await;
    let k = key(&p.id, "PAYMENT_KEY", "server_only");
    keys::insert(&mut c, &k).await.unwrap();
    let android = insert_target(&mut c, &p.id, &e.id, "android").await;
    let err = assign(&mut c, &k.id, &android).await.unwrap_err();
    assert!(err.to_string().contains("server_only_to_client"), "{err}");
    let server = insert_target(&mut c, &p.id, &e.id, "server_env").await;
    assign(&mut c, &k.id, &server).await.unwrap();
    // A public key may go to a client target.
    let pubk = key(&p.id, "PUBLIC_URL", "public");
    keys::insert(&mut c, &pubk).await.unwrap();
    assign(&mut c, &pubk.id, &android).await.unwrap();
}

#[tokio::test]
async fn trigger_refuses_exposure_flip_with_client_assignment() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let e = dev_env(&mut c, &p.id).await;
    let mut k = key(&p.id, "PUBLIC_URL", "public");
    keys::insert(&mut c, &k).await.unwrap();
    let web = insert_target(&mut c, &p.id, &e.id, "web").await;
    assign(&mut c, &k.id, &web).await.unwrap();
    assert_eq!(keys::client_assignments(&mut c, &k.id).await.unwrap(), 1);
    k.exposure = "server_only".to_owned();
    let err = keys::update(&mut c, &k).await.unwrap_err();
    assert!(err.to_string().contains("server_only_to_client"), "{err}");
    assert!(keys::is_exposure_refusal(&err), "{err}");
    let row = keys::by_name(&mut c, &p.id, "PUBLIC_URL")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.exposure, "public");
}

#[tokio::test]
async fn key_name_unique_among_live_keys() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let k = key(&p.id, "PAYMENT_KEY", "server_only");
    keys::insert(&mut c, &k).await.unwrap();
    assert!(
        keys::insert(&mut c, &key(&p.id, "PAYMENT_KEY", "server_only"))
            .await
            .is_err()
    );
    keys::soft_delete(&mut c, &k.id, 300).await.unwrap();
    assert!(
        keys::by_name(&mut c, &p.id, "PAYMENT_KEY")
            .await
            .unwrap()
            .is_none()
    );
    keys::insert(&mut c, &key(&p.id, "PAYMENT_KEY", "server_only"))
        .await
        .unwrap();
    assert_eq!(
        keys::list_for_project(&mut c, &p.id).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn value_versions_unique_and_next_version_increments() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let e = dev_env(&mut c, &p.id).await;
    let k = key(&p.id, "PAYMENT_KEY", "server_only");
    keys::insert(&mut c, &k).await.unwrap();

    for env in [None, Some(e.id.as_str())] {
        assert_eq!(values::next_version(&mut c, &k.id, env).await.unwrap(), 1);
        assert!(values::current(&mut c, &k.id, env).await.unwrap().is_none());
        let v1 = values::insert(&mut c, &value(&k.id, env, 1)).await.unwrap();
        assert_eq!(v1.version, 1);
        assert_eq!(v1.ciphertext, vec![1, 2, 3]);
        assert_eq!(values::next_version(&mut c, &k.id, env).await.unwrap(), 2);
        // Duplicate (key, env, version) is refused, also for the shared layer (env NULL).
        assert!(values::insert(&mut c, &value(&k.id, env, 1)).await.is_err());
        values::insert(&mut c, &value(&k.id, env, 2)).await.unwrap();
        assert_eq!(values::next_version(&mut c, &k.id, env).await.unwrap(), 3);
        assert_eq!(
            values::current(&mut c, &k.id, env)
                .await
                .unwrap()
                .unwrap()
                .version,
            2
        );
        assert_eq!(
            values::at_version(&mut c, &k.id, env, 1)
                .await
                .unwrap()
                .unwrap()
                .version,
            1
        );
        assert!(
            values::at_version(&mut c, &k.id, env, 9)
                .await
                .unwrap()
                .is_none()
        );
        let meta = values::versions(&mut c, &k.id, env).await.unwrap();
        assert_eq!(meta.iter().map(|m| m.version).collect::<Vec<_>>(), [2, 1]);
    }
    // Layers do not bleed into each other.
    assert_eq!(values::next_version(&mut c, &k.id, None).await.unwrap(), 3);
}

fn sys(kind: &str, owner: &str, field: &str, version: i64) -> SysRow {
    SysRow {
        id: id(),
        owner_kind: kind.to_owned(),
        owner_id: owner.to_owned(),
        field: field.to_owned(),
        version,
        ciphertext: vec![9; 4],
        wrapped_dek: vec![8; 4],
        sk_id: "sk1".to_owned(),
        created_at: 1000 + version,
        created_by: "system:test".to_owned(),
        superseded_at: None,
    }
}

#[tokio::test]
async fn system_prune_keeps_five() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    for v in 1..=8 {
        system::insert(&mut c, &sys("connector", "c1", "token", v))
            .await
            .unwrap();
    }
    system::insert(&mut c, &sys("connector", "c1", "other", 1))
        .await
        .unwrap();
    system::insert(&mut c, &sys("connector", "c2", "token", 1))
        .await
        .unwrap();
    assert_eq!(
        system::latest(&mut c, "connector", "c1", "token")
            .await
            .unwrap()
            .unwrap()
            .version,
        8
    );
    system::prune_keep(&mut c, "connector", "c1", "token", 5)
        .await
        .unwrap();
    let left: Vec<i64> = sqlx::query_scalar("SELECT version FROM vault_system_secrets WHERE owner_id='c1' AND field='token' ORDER BY version")
        .fetch_all(&mut *c)
        .await
        .unwrap();
    assert_eq!(left, [4, 5, 6, 7, 8]);
    // Other fields and owners untouched; older versions were marked superseded.
    assert!(
        system::latest(&mut c, "connector", "c1", "other")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        system::latest(&mut c, "connector", "c2", "token")
            .await
            .unwrap()
            .is_some()
    );
    let sup: Option<i64> = sqlx::query_scalar("SELECT superseded_at FROM vault_system_secrets WHERE owner_id='c1' AND field='token' AND version=7")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(sup, Some(1008));
    system::delete_owner(&mut c, "connector", "c1")
        .await
        .unwrap();
    assert!(
        system::latest(&mut c, "connector", "c1", "token")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        system::latest(&mut c, "connector", "c2", "token")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn meta_keyring_projects_imports_roundtrip() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    assert!(meta::get(&mut c).await.unwrap().is_none());
    let m = meta::MetaRow {
        state: meta::MetaState::NeedsRecoveryKit,
        mode: "auto".to_owned(),
        mk_id: "mk1".to_owned(),
        sk_id: "sk1".to_owned(),
        mk_verifier: vec![3; 32],
        recovery_kit_at: None,
        created_at: 50,
    };
    meta::insert(&mut c, &m).await.unwrap();
    assert!(meta::insert(&mut c, &m).await.is_err(), "single row");
    meta::set_recovery_kit_at(&mut c, 60).await.unwrap();
    meta::set_state(&mut c, meta::MetaState::Ready)
        .await
        .unwrap();
    let got = meta::get(&mut c).await.unwrap().unwrap();
    assert_eq!(got.state, meta::MetaState::Ready);
    assert_eq!(got.recovery_kit_at, Some(60));
    assert_eq!(got.mk_verifier, vec![3; 32]);

    assert!(
        keyring::get(&mut c, Slot::Unlock, KeyKindTag::Mk)
            .await
            .unwrap()
            .is_none()
    );
    keyring::put(
        &mut c,
        Slot::Unlock,
        KeyKindTag::Mk,
        "mk1",
        &[1, 2],
        "system:vault",
        70,
    )
    .await
    .unwrap();
    keyring::put(
        &mut c,
        Slot::Unlock,
        KeyKindTag::Mk,
        "mk1",
        &[5, 6],
        "system:vault",
        71,
    )
    .await
    .unwrap();
    let s = keyring::get(&mut c, Slot::Unlock, KeyKindTag::Mk)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (s.key_id.as_str(), s.wrapped.as_slice(), s.created_at),
        ("mk1", &[5u8, 6][..], 71)
    );
    assert!(
        keyring::get(&mut c, Slot::Unlock, KeyKindTag::Sk)
            .await
            .unwrap()
            .is_none()
    );
    keyring::delete(&mut c, Slot::Unlock, KeyKindTag::Mk)
        .await
        .unwrap();
    assert!(
        keyring::get(&mut c, Slot::Unlock, KeyKindTag::Mk)
            .await
            .unwrap()
            .is_none()
    );

    let mut p = project(&mut c, "shop").await;
    assert_eq!(
        projects::by_slug(&mut c, "shop").await.unwrap().unwrap().id,
        p.id
    );
    p.name = "Shop 2".to_owned();
    projects::update(&mut c, &p).await.unwrap();
    assert_eq!(
        projects::list(&mut c, false).await.unwrap()[0].name,
        "Shop 2"
    );
    let e = dev_env(&mut c, &p.id).await;
    assert_eq!(
        projects::environments::list_for(&mut c, &p.id)
            .await
            .unwrap()
            .len(),
        1
    );
    projects::environments::soft_remove(&mut c, &e.id, 200)
        .await
        .unwrap();
    assert!(
        projects::environments::list_for(&mut c, &p.id)
            .await
            .unwrap()
            .is_empty()
    );

    let imp = imports::ImportRow {
        id: id(),
        project_id: p.id.clone(),
        source: "paste".to_owned(),
        original: vec![1; 10],
        key_count: 3,
        created_at: 100,
        created_by: "user:test".to_owned(),
    };
    imports::insert(&mut c, &imp).await.unwrap();
    assert!(
        imports::purge_older_than(&mut c, 100)
            .await
            .unwrap()
            .is_empty()
    );
    let gone = imports::purge_older_than(&mut c, 101).await.unwrap();
    assert_eq!(gone, [(imp.id.clone(), "shop".to_owned())]);
    projects::archive(&mut c, &p.id, 400).await.unwrap();
    assert!(projects::list(&mut c, false).await.unwrap().is_empty());
    assert_eq!(projects::list(&mut c, true).await.unwrap().len(), 1);
}

#[tokio::test]
async fn revealable_and_note_checks() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let mut k = key(&p.id, "PUBLIC_URL", "public");
    k.kind = "plain".to_owned();
    k.revealable = true;
    assert!(
        keys::insert(&mut c, &k).await.is_err(),
        "plain key cannot be revealable"
    );
    k.revealable = false;
    k.note = Some("x".repeat(201));
    assert!(
        keys::insert(&mut c, &k).await.is_err(),
        "note over 200 chars"
    );
    k.note = Some("x".repeat(200));
    keys::insert(&mut c, &k).await.unwrap();
    k.kind = "secret".to_owned();
    k.revealable = true;
    keys::update(&mut c, &k).await.unwrap();
    k.kind = "plain".to_owned();
    assert!(
        keys::update(&mut c, &k).await.is_err(),
        "plain + revealable on update"
    );
}

#[tokio::test]
async fn trigger_refuses_target_kind_flip_and_assignment_move() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let e = dev_env(&mut c, &p.id).await;
    let k = key(&p.id, "PAYMENT_KEY", "server_only");
    keys::insert(&mut c, &k).await.unwrap();
    let server = insert_target(&mut c, &p.id, &e.id, "server_env").await;
    let android = insert_target(&mut c, &p.id, &e.id, "android").await;
    assign(&mut c, &k.id, &server).await.unwrap();

    let err = sqlx::query("UPDATE vault_targets SET kind = 'web' WHERE id = ?")
        .bind(&server)
        .execute(&mut *c)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("server_only_to_client"), "{err}");

    let err = sqlx::query("UPDATE vault_key_targets SET target_id = ? WHERE key_id = ?")
        .bind(&android)
        .bind(&k.id)
        .execute(&mut *c)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("server_only_to_client"), "{err}");

    // Allowed moves still work: server_env -> machine.
    sqlx::query("UPDATE vault_targets SET kind = 'machine' WHERE id = ?")
        .bind(&server)
        .execute(&mut *c)
        .await
        .unwrap();
}

#[tokio::test]
async fn exposure_refusal_predicate_only_matches_the_trigger() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let k = key(&p.id, "PAYMENT_KEY", "public");
    keys::insert(&mut c, &k).await.unwrap();
    // A unique violation is not an exposure refusal.
    let dup = KeyRow {
        id: id(),
        ..k.clone()
    };
    let err = keys::insert(&mut c, &dup).await.unwrap_err();
    assert!(!keys::is_exposure_refusal(&err), "{err}");
    // No client assignment: none counted.
    assert_eq!(keys::client_assignments(&mut c, &k.id).await.unwrap(), 0);
    assert_eq!(
        keys::default_rotation_days(&mut c).await.unwrap(),
        Some(Some(365))
    );
}

#[tokio::test]
async fn current_layers_tops_live_envs_and_plain_only_ciphertext() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let dev = dev_env(&mut c, &p.id).await;
    let prod = EnvRow {
        id: id(),
        project_id: p.id.clone(),
        slug: "prod".to_owned(),
        position: 1,
    };
    projects::environments::insert(&mut c, &prod).await.unwrap();
    let secret = key(&p.id, "PAYMENT_KEY", "public");
    keys::insert(&mut c, &secret).await.unwrap();
    let plain = KeyRow {
        id: id(),
        name: "SITE_URL".to_owned(),
        kind: "plain".to_owned(),
        ..secret.clone()
    };
    keys::insert(&mut c, &plain).await.unwrap();
    for (k, env, v) in [
        (&secret.id, None, 1),
        (&secret.id, None, 2),
        (&secret.id, Some(&dev.id), 1),
        (&plain.id, None, 1),
        (&plain.id, Some(&prod.id), 1),
        (&plain.id, Some(&prod.id), 2),
    ] {
        values::insert(&mut c, &value(k, env.map(String::as_str), v))
            .await
            .unwrap();
    }

    let all = values::current_layers(&mut c, &p.id, None, None, true)
        .await
        .unwrap();
    let got: Vec<(String, Option<String>, u32, bool)> = all
        .iter()
        .map(|r| {
            (
                r.key_id.clone(),
                r.env_slug.clone(),
                r.version,
                r.ciphertext.is_some(),
            )
        })
        .collect();
    let mut want = vec![
        (secret.id.clone(), None, 2, false),
        (secret.id.clone(), Some("development".to_owned()), 1, false),
        (plain.id.clone(), None, 1, true),
        (plain.id.clone(), Some("prod".to_owned()), 2, true),
    ];
    want.sort();
    let mut got_sorted = got.clone();
    got_sorted.sort();
    assert_eq!(got_sorted, want);
    // Shared first within a key.
    let first_plain = all.iter().find(|r| r.key_id == plain.id).unwrap();
    assert_eq!(first_plain.env_id, None);

    // Without plain: no ciphertext at all.
    let bare = values::current_layers(&mut c, &p.id, None, None, false)
        .await
        .unwrap();
    assert_eq!(bare.len(), 4);
    assert!(
        bare.iter()
            .all(|r| r.ciphertext.is_none() && r.wrapped_dek.is_none())
    );

    // One environment: shared plus that one.
    let only = values::current_layers(&mut c, &p.id, Some(&prod.id), None, false)
        .await
        .unwrap();
    let envs: Vec<Option<String>> = only.iter().map(|r| r.env_slug.clone()).collect();
    assert_eq!(only.len(), 3, "{envs:?}");
    assert!(!envs.contains(&Some("development".to_owned())));

    // One key: only its layers.
    let one = values::current_layers(&mut c, &p.id, None, Some(&plain.id), true)
        .await
        .unwrap();
    assert_eq!(one.len(), 2);
    assert!(
        one.iter()
            .all(|r| r.key_id == plain.id && r.ciphertext.is_some())
    );
    let both = values::current_layers(&mut c, &p.id, Some(&prod.id), Some(&secret.id), false)
        .await
        .unwrap();
    assert_eq!(both.len(), 1);
    assert_eq!(
        (both[0].key_id.as_str(), both[0].env_id.as_deref()),
        (secret.id.as_str(), None)
    );

    // A removed environment's layers leave the list; a deleted key's too.
    projects::environments::soft_remove(&mut c, &prod.id, 300)
        .await
        .unwrap();
    keys::soft_delete(&mut c, &secret.id, 300).await.unwrap();
    let left = values::current_layers(&mut c, &p.id, None, None, true)
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        (left[0].key_id.as_str(), left[0].env_id.as_deref()),
        (plain.id.as_str(), None)
    );
}

/// C50: `current_layers` picks a layer's current row with `NOT EXISTS` (no
/// higher version) rather than a correlated `MAX(version)`. Both must name
/// the same rows: shared and environment layers, versions inserted out of
/// order, a tombstone on top and one buried under a newer value. A tie
/// cannot exist: the unique index refuses a second row at the same version.
#[tokio::test]
async fn current_layers_matches_the_max_version_rule() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let p = project(&mut c, "shop").await;
    let dev = dev_env(&mut c, &p.id).await;
    let prod = EnvRow {
        id: id(),
        project_id: p.id.clone(),
        slug: "prod".to_owned(),
        position: 1,
    };
    projects::environments::insert(&mut c, &prod).await.unwrap();
    let a = key(&p.id, "A_KEY", "public");
    let b = key(&p.id, "B_KEY", "public");
    let other = project(&mut c, "other").await;
    let o = key(&other.id, "A_KEY", "public");
    for k in [&a, &b, &o] {
        keys::insert(&mut c, k).await.unwrap();
    }
    let tomb = |k: &str, env: Option<&str>, v: u32| NewValue {
        tombstone: true,
        ..value(k, env, v)
    };
    for v in [
        value(&a.id, None, 2),
        value(&a.id, None, 1),
        value(&a.id, None, 3),
        tomb(&a.id, Some(&dev.id), 1),
        value(&a.id, Some(&dev.id), 2),
        value(&a.id, Some(&prod.id), 1),
        tomb(&a.id, Some(&prod.id), 2),
        tomb(&b.id, None, 1),
        value(&b.id, Some(&prod.id), 4),
        value(&b.id, Some(&prod.id), 2),
        value(&o.id, None, 9),
    ] {
        values::insert(&mut c, &v).await.unwrap();
    }
    // No tie: the same layer and version twice is refused.
    assert!(
        values::insert(&mut c, &value(&a.id, None, 3))
            .await
            .is_err()
    );

    let want: Vec<(String, String, Option<String>, i64, bool)> = sqlx::query_as(
        "SELECT v.id, v.key_id, v.env_id, v.version, v.tombstone FROM vault_values v \
         JOIN vault_keys k ON k.id = v.key_id \
         WHERE k.project_id = ?1 AND v.version = ( \
             SELECT MAX(w.version) FROM vault_values w WHERE w.key_id = v.key_id \
               AND COALESCE(w.env_id, '') = COALESCE(v.env_id, '')) \
         ORDER BY v.id",
    )
    .bind(&p.id)
    .fetch_all(&mut *c)
    .await
    .unwrap();
    let mut got: Vec<(String, String, Option<String>, i64, bool)> =
        values::current_layers(&mut c, &p.id, None, None, false)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.id, r.key_id, r.env_id, i64::from(r.version), r.tombstone))
            .collect();
    got.sort();
    assert_eq!(got, want);
    let tops: Vec<(i64, bool)> = got.iter().map(|g| (g.3, g.4)).collect();
    assert_eq!(tops.len(), 5, "{tops:?}");
    assert!(tops.contains(&(3, false)) && tops.contains(&(2, true)));
    assert!(tops.contains(&(1, true)) && tops.contains(&(4, false)));
}
