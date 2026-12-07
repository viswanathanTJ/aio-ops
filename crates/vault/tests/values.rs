// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `values::{set_value, tombstone, decrypt}`: the seal path matches the open
//! path the redaction feed and the key list use, versions append, flags are
//! computed at write time and a moved ciphertext fails closed.

use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_secrets::SecretValue;
use aio_ops_vault::crypto::{CryptoError, Key32, fingerprint};
use aio_ops_vault::keyring::{self, Keys};
use aio_ops_vault::model::{self, Source};
use aio_ops_vault::repo::keys::{self, KeyRow};
use aio_ops_vault::repo::projects::{self, EnvRow, ProjectRow, environments};
use aio_ops_vault::repo::values;
use aio_ops_vault::values::{Origin, decrypt, set_value, tombstone};

/// A random 32-byte hex value, built at run time.
fn secret() -> String {
    Key32::random()
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn setup(c: &mut SqliteConnection) -> (Keys, KeyRow, EnvRow) {
    let keys = keyring::init(c, &Key32::random(), 100, "system:test")
        .await
        .unwrap();
    let p = ProjectRow {
        id: model::new_id(),
        slug: "shop".to_owned(),
        name: "Shop".to_owned(),
        kind: "server_app".to_owned(),
        app_ref: None,
        policy: model::Policy::default().to_json(),
        created_at: 100,
        archived_at: None,
    };
    projects::insert(c, &p).await.unwrap();
    let e = EnvRow {
        id: model::new_id(),
        project_id: p.id.clone(),
        slug: "prod".to_owned(),
        position: 1,
    };
    environments::insert(c, &e).await.unwrap();
    let k = KeyRow {
        id: model::new_id(),
        project_id: p.id,
        name: "PAYMENT_KEY".to_owned(),
        kind: "secret".to_owned(),
        exposure: "server_only".to_owned(),
        revealable: false,
        rotate_after_days: None,
        note: None,
        created_at: 100,
        created_by: "user:test".to_owned(),
        deleted_at: None,
    };
    keys::insert(c, &k).await.unwrap();
    (keys, k, e)
}

fn ui(now: i64) -> Origin<'static> {
    Origin {
        source: Source::Ui,
        restored_from_version: None,
        by: "user:u1",
        now,
    }
}

#[tokio::test]
async fn set_tombstone_decrypt_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let (keys, k, e) = setup(&mut c).await;
    let env = Some(e.id.as_str());

    let text = secret();
    let m1 = set_value(
        &mut c,
        &keys,
        &k.id,
        env,
        &SecretValue::from_str(&text),
        &ui(200),
    )
    .await
    .unwrap();
    assert_eq!(
        (m1.version, m1.is_empty, m1.is_placeholder),
        (1, false, false)
    );
    assert_eq!(m1.source, "ui");
    let row = values::current(&mut c, &k.id, env).await.unwrap().unwrap();
    assert_eq!(decrypt(&keys, &row).unwrap().expose(), text.as_bytes());
    assert_eq!(
        row.fp,
        fingerprint(&keys.fpk(), &k.id, text.as_bytes())
            .unwrap()
            .to_vec()
    );
    // The redaction feed's open path reads the same row.
    assert_eq!(
        aio_ops_vault::values::open(&keys.kek(), &(&row).into())
            .unwrap()
            .as_slice(),
        text.as_bytes()
    );

    // Flags, the shared layer's own versions, and a restore stamp.
    let shared = set_value(
        &mut c,
        &keys,
        &k.id,
        None,
        &SecretValue::from_str(""),
        &ui(201),
    )
    .await
    .unwrap();
    assert_eq!(
        (shared.version, shared.is_empty, shared.is_placeholder),
        (1, true, true)
    );
    let restored = set_value(
        &mut c,
        &keys,
        &k.id,
        env,
        &decrypt(&keys, &row).unwrap(),
        &Origin {
            source: Source::Restore,
            restored_from_version: Some(1),
            by: "user:u1",
            now: 202,
        },
    )
    .await
    .unwrap();
    assert_eq!(restored.version, 2);
    assert_eq!(restored.source, "restore");
    assert_eq!(restored.restored_from_version, Some(1));

    // A tombstone appends once; a second one writes nothing.
    let t = tombstone(&mut c, &keys, &k.id, env, &ui(203))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((t.version, t.tombstone), (3, true));
    assert!(
        tombstone(&mut c, &keys, &k.id, env, &ui(204))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(values::versions(&mut c, &k.id, env).await.unwrap().len(), 3);

    // A ciphertext moved onto another row fails closed.
    let v1 = values::at_version(&mut c, &k.id, env, 1)
        .await
        .unwrap()
        .unwrap();
    let mut moved = values::at_version(&mut c, &k.id, None, 1)
        .await
        .unwrap()
        .unwrap();
    moved.ciphertext = v1.ciphertext.clone();
    moved.wrapped_dek = v1.wrapped_dek.clone();
    assert_eq!(decrypt(&keys, &moved).err(), Some(CryptoError::Open));
}
