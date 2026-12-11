// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `VaultStore`: startup, the stub-to-system-key rewrap, system secrets under
//! the SK and the redaction feed. Every key and value is generated at run time.

use std::sync::{Arc, Mutex};

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_core::Clock;
use aio_ops_db::sqlx::{self, SqlitePool};
use aio_ops_redact::KnownValues;
use aio_ops_secrets::{
    EnvTargetRef, LocalSealedStore, OwnerKind, SecretError, SecretStore, SecretValue,
    SystemSecretRef, VaultEvent, VaultState,
};
use aio_ops_vault::crypto::{Key32, envelope_seal, fingerprint};
use aio_ops_vault::repo::{keys::KeyRow, projects::ProjectRow, values::NewValue};
use aio_ops_vault::store::{StartReport, VaultStore};
use aio_ops_vault::{aad, repo};
use futures_util::TryStreamExt;
use time::OffsetDateTime;

/// A clock that only moves when told to.
struct FakeClock(Mutex<OffsetDateTime>);

impl FakeClock {
    fn new() -> Self {
        Self(Mutex::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        ))
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

struct Env {
    _dir: tempfile::TempDir,
    pool: SqlitePool,
    key: Arc<LocalKey>,
    audit: Arc<Audit>,
    clock: Arc<FakeClock>,
    known: &'static KnownValues,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let clock = Arc::new(FakeClock::new());
        let audit = Arc::new(Audit::new(pool.clone(), key.clone(), clock.clone()));
        let known: &'static KnownValues = Box::leak(Box::new(KnownValues::new()));
        Self {
            _dir: dir,
            pool,
            key,
            audit,
            clock,
            known,
        }
    }

    fn store(&self) -> VaultStore {
        VaultStore::new(
            self.key.clone(),
            self.pool.clone(),
            self.audit.clone(),
            self.clock.clone(),
        )
        .with_known(self.known)
    }

    fn stub(&self) -> LocalSealedStore {
        LocalSealedStore::new(self.key.clone(), self.pool.clone())
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    async fn stub_rows(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM sealed_secrets").await
    }

    async fn vault_rows(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM vault_system_secrets")
            .await
    }

    async fn audits(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = ?")
            .bind(action)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// `(version, live)` of every vault row of the field, oldest first.
    async fn vault_versions(&self, r: &SystemSecretRef) -> Vec<(i64, bool)> {
        sqlx::query_as(
            "SELECT version, superseded_at IS NULL FROM vault_system_secrets \
             WHERE owner_kind = ? AND owner_id = ? AND field = ? ORDER BY version",
        )
        .bind(r.owner_kind.as_str())
        .bind(&r.owner_id)
        .bind(&r.field)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }
}

fn sref(owner_id: &str, field: &str) -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::AlertChannel,
        owner_id: owner_id.to_owned(),
        field: field.to_owned(),
    }
}

/// A fresh value of exactly `len` characters, built at run time.
fn value(len: usize) -> String {
    let mut s = String::new();
    while s.len() < len {
        // The random part only: ULIDs made in the same millisecond share a prefix.
        s.push_str(&format!("{:020x}", ulid::Ulid::generate().random()));
    }
    s.truncate(len);
    s
}

async fn put(
    pool: &SqlitePool,
    store: &dyn SecretStore,
    r: &SystemSecretRef,
    v: &str,
) -> Result<u32, SecretError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let out = store
        .put_system(&mut tx, r, SecretValue::from_str(v), "system:test")
        .await;
    if out.is_ok() {
        tx.commit().await.unwrap();
    }
    out
}

async fn get(store: &dyn SecretStore, r: &SystemSecretRef) -> String {
    let v = store.get_system(r).await.unwrap();
    String::from_utf8(v.expose().to_vec()).unwrap()
}

#[tokio::test]
async fn no_key_is_not_set_up_and_uses_stub() {
    let env = Env::new().await;
    let store = env.store();
    let report: StartReport = store.start(None).await.unwrap();
    assert_eq!(report.state, VaultState::NotSetUp);
    assert!(!report.initialized);
    assert_eq!(report.reason, None);
    assert_eq!(store.state(), VaultState::NotSetUp);
    assert!(store.system_available());
    assert!(matches!(store.keys(), Err(SecretError::NotSetUp)));

    let r = sref("chan-1", "secret_json");
    let v = value(20);
    assert_eq!(put(&env.pool, &store, &r, &v).await.unwrap(), 1);
    assert_eq!(env.stub_rows().await, 1);
    assert_eq!(env.vault_rows().await, 0);
    assert_eq!(get(&store, &r).await, v);
    assert!(store.has_system(&r).await.unwrap());
}

#[tokio::test]
async fn first_start_initialises_and_audits() {
    let env = Env::new().await;
    let uk = Key32::random();
    let store = env.store();
    let mut events = store.subscribe();
    let report = store
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    assert_eq!(report.state, VaultState::NeedsRecoveryKit);
    assert!(report.initialized);
    assert_eq!(report.migrated, 0);
    assert_eq!(store.state(), VaultState::NeedsRecoveryKit);
    assert!(store.system_available());
    assert!(store.keys().is_ok());
    assert_eq!(events.try_recv().unwrap(), VaultEvent::Unlocked);

    assert_eq!(env.audits("vault.initialized").await, 1);
    let (kind, id): (String, Option<String>) = sqlx::query_as(
        "SELECT actor_kind, actor_id FROM audit_log WHERE action = 'vault.initialized'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!((kind.as_str(), id.as_deref()), ("system", Some("vault")));

    // A second start loads the keyring; nothing is re-initialised or re-audited.
    let again = env.store();
    let report = again.start(Some(uk)).await.unwrap();
    assert_eq!(report.state, VaultState::NeedsRecoveryKit);
    assert!(!report.initialized);
    assert_eq!(env.audits("vault.initialized").await, 1);
    assert_eq!(again.keys().unwrap().sk_id(), store.keys().unwrap().sk_id());
}

#[tokio::test]
async fn stub_rows_readable_in_every_phase() {
    let env = Env::new().await;
    let r = sref("chan-1", "secret_json");
    let (old, newest) = (value(24), value(24));
    // Written by another lane before M3a, straight through the stub.
    let stub = env.stub();
    put(&env.pool, &stub, &r, &old).await.unwrap();
    put(&env.pool, &stub, &r, &newest).await.unwrap();

    // (a) Upgraded server with no unlock key.
    let a = env.store();
    a.start(None).await.unwrap();
    assert_eq!(get(&a, &r).await, newest);

    // (b) The key appeared but the rewrap has not run yet.
    let uk = Key32::random();
    let b = env.store();
    let report = b
        .load_keyring(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    assert_eq!(report.state, VaultState::NeedsRecoveryKit);
    assert_eq!(env.stub_rows().await, 2);
    assert_eq!(get(&b, &r).await, newest);
    assert!(b.has_system(&r).await.unwrap());

    // (c) After the rewrap.
    assert_eq!(b.rewrap_stub().await.unwrap(), 1);
    assert_eq!(env.stub_rows().await, 0);
    assert_eq!(env.vault_versions(&r).await, vec![(1, false), (2, true)]);
    assert_eq!(get(&b, &r).await, newest);

    // A later start re-runs nothing and keeps the newest version.
    let c = env.store();
    let report = c.start(Some(uk)).await.unwrap();
    assert_eq!(report.migrated, 0);
    assert_eq!(get(&c, &r).await, newest);
    assert_eq!(env.audits("vault.legacy_migrated").await, 1);
}

/// The db file and its WAL, as bytes.
fn db_files(env: &Env) -> Vec<u8> {
    let mut out = Vec::new();
    for name in ["t.db", "t.db-wal"] {
        if let Ok(b) = std::fs::read(env._dir.path().join(name)) {
            out.extend_from_slice(&b);
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Ruling C42: the rewrap deletes the stub rows on a connection with
/// `secure_delete` on and truncates the WAL after, so the sealed stub bytes
/// are in neither file afterwards.
#[tokio::test]
async fn rewrap_leaves_no_stub_bytes_in_the_db_files() {
    let env = Env::new().await;
    let r = sref("chan-1", "secret_json");
    put(&env.pool, &env.stub(), &r, &value(24)).await.unwrap();
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM sealed_secrets")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    // A short slice from the middle: one page holds it whole.
    let mid = sealed.len() / 2;
    let needle = sealed[mid - 8..mid + 8].to_vec();
    // Into the main file, with the WAL empty: the TRUNCATE checkpoint
    // after the rewrap would then copy the page back with the deleted
    // cell's bytes still in its free space, so only secure_delete zeroes
    // them (C46 review: the pragma itself matters, not only the checkpoint).
    let (busy, _, _): (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(busy, 0);
    assert!(
        contains(&db_files(&env), &needle),
        "needle not on disk before"
    );

    let report = env.store().start(Some(Key32::random())).await.unwrap();
    assert_eq!(report.migrated, 1);
    assert_eq!(env.stub_rows().await, 0);
    assert!(
        !contains(&db_files(&env), &needle),
        "sealed stub bytes are still in the db file or WAL"
    );
}

#[tokio::test]
async fn rewrap_is_idempotent_and_resumes() {
    let env = Env::new().await;
    let stub = env.stub();
    let alpha = sref("owner-alpha", "secret_json");
    let bravo = sref("owner-bravo", "secret_json");
    let alpha_vals = [value(20), value(20)];
    let bravo_vals = [value(20), value(20), value(20)];
    for v in &alpha_vals {
        put(&env.pool, &stub, &alpha, v).await.unwrap();
    }
    for v in &bravo_vals {
        put(&env.pool, &stub, &bravo, v).await.unwrap();
    }
    // The second group's transaction fails at its audit row.
    sqlx::query(
        "CREATE TRIGGER block_audit BEFORE INSERT ON audit_log \
         WHEN NEW.summary LIKE '%owner-bravo%' BEGIN SELECT RAISE(ABORT, 'x'); END",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    let store = env.store();
    let report = store.start(Some(Key32::random())).await.unwrap();
    assert_eq!((report.migrated, report.failed), (1, 1));
    assert_eq!(
        env.vault_versions(&alpha).await,
        vec![(1, false), (2, true)]
    );
    assert!(env.vault_versions(&bravo).await.is_empty());
    assert_eq!(env.stub_rows().await, 3);
    assert_eq!(get(&store, &alpha).await, alpha_vals[1]);
    // Crash window: still readable from the stub.
    assert_eq!(get(&store, &bravo).await, bravo_vals[2]);

    // A write between the failed and the next rewrap continues the version.
    let fourth = value(20);
    assert_eq!(put(&env.pool, &store, &bravo, &fourth).await.unwrap(), 4);
    assert_eq!(env.stub_rows().await, 3);

    sqlx::query("DROP TRIGGER block_audit")
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(store.rewrap_stub().await.unwrap(), 1);
    assert_eq!(store.rewrap_stub().await.unwrap(), 0);
    assert_eq!(env.stub_rows().await, 0);
    assert_eq!(
        env.vault_versions(&bravo).await,
        vec![(1, false), (2, false), (3, false), (4, true)]
    );
    assert_eq!(get(&store, &bravo).await, fourth);
    assert_eq!(get(&store, &alpha).await, alpha_vals[1]);
    assert_eq!(env.audits("vault.legacy_migrated").await, 2);
    // Summaries name the group only.
    let summaries: Vec<String> =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'vault.legacy_migrated'")
            .fetch_all(&env.pool)
            .await
            .unwrap();
    for s in &summaries {
        for v in alpha_vals.iter().chain(&bravo_vals) {
            assert!(!s.contains(v.as_str()));
        }
        assert!(s.contains("alert_channel") && s.contains("secret_json"));
    }
}

#[tokio::test]
async fn put_after_setup_goes_under_sk_and_version_continues() {
    let env = Env::new().await;
    let stub = env.stub();
    let r = sref("chan-1", "secret_json");
    put(&env.pool, &stub, &r, &value(20)).await.unwrap();
    put(&env.pool, &stub, &r, &value(20)).await.unwrap();

    let store = env.store();
    store.load_keyring(Some(Key32::random())).await.unwrap();
    let third = value(20);
    assert_eq!(put(&env.pool, &store, &r, &third).await.unwrap(), 3);
    assert_eq!(env.vault_versions(&r).await, vec![(3, true)]);
    // The stub is never written once the keys are loaded.
    assert_eq!(env.stub_rows().await, 2);
    assert_eq!(get(&store, &r).await, third);

    assert_eq!(store.rewrap_stub().await.unwrap(), 1);
    assert_eq!(
        env.vault_versions(&r).await,
        vec![(1, false), (2, false), (3, true)]
    );
    assert_eq!(get(&store, &r).await, third);

    // Keep 5.
    let mut last = String::new();
    for want in 4..=8 {
        last = value(20);
        assert_eq!(put(&env.pool, &store, &r, &last).await.unwrap(), want);
    }
    let versions: Vec<i64> = env.vault_versions(&r).await.iter().map(|v| v.0).collect();
    assert_eq!(versions, vec![4, 5, 6, 7, 8]);
    assert_eq!(get(&store, &r).await, last);
    assert_eq!(env.stub_rows().await, 0);

    // delete_system covers both tables.
    put(&env.pool, &stub, &sref("chan-1", "other"), &value(20))
        .await
        .unwrap();
    let mut tx = env.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    store
        .delete_system(&mut tx, OwnerKind::AlertChannel, "chan-1")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!((env.stub_rows().await, env.vault_rows().await), (0, 0));
    assert!(!store.has_system(&r).await.unwrap());
    assert!(matches!(
        store.get_system(&r).await,
        Err(SecretError::NotFound)
    ));
}

#[tokio::test]
async fn foreign_unlock_key_is_sealed_not_reinitialised() {
    let env = Env::new().await;
    let first = env.store();
    first.start(Some(Key32::random())).await.unwrap();
    let r = sref("chan-1", "secret_json");
    put(&env.pool, &first, &r, &value(20)).await.unwrap();
    let meta_before: (String, String, Vec<u8>, String) =
        sqlx::query_as("SELECT mk_id, sk_id, mk_verifier, state FROM vault_meta")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    let slots_before = env.count("SELECT COUNT(*) FROM vault_keyring").await;

    let store = env.store();
    let seen: Arc<Mutex<Vec<VaultEvent>>> = Arc::default();
    let sink = seen.clone();
    store.emit_hook(Arc::new(move |e| sink.lock().unwrap().push(e)));
    let report = store.start(Some(Key32::random())).await.unwrap();
    assert_eq!(report.state, VaultState::Sealed);
    assert_eq!(report.reason, Some("wrong_unlock_key"));
    assert!(!report.initialized);
    assert_eq!(store.state(), VaultState::Sealed);
    assert_eq!(store.sealed_reason(), Some("wrong_unlock_key"));
    assert!(!store.system_available());
    assert!(matches!(store.keys(), Err(SecretError::Sealed)));
    assert_eq!(*seen.lock().unwrap(), vec![VaultEvent::Sealed]);

    let meta_after: (String, String, Vec<u8>, String) =
        sqlx::query_as("SELECT mk_id, sk_id, mk_verifier, state FROM vault_meta")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(meta_before, meta_after);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM vault_keyring").await,
        slots_before
    );
    assert_eq!(env.audits("vault.initialized").await, 1);

    assert!(matches!(
        store.get_system(&r).await,
        Err(SecretError::Sealed)
    ));
    assert!(matches!(
        put(&env.pool, &store, &r, &value(20)).await,
        Err(SecretError::Sealed)
    ));
    assert_eq!(env.stub_rows().await, 0);
}

#[tokio::test]
async fn meta_without_key_is_sealed_no_stub_writes() {
    let env = Env::new().await;
    env.store().start(Some(Key32::random())).await.unwrap();
    let r = sref("chan-1", "secret_json");

    // Restart without the unlock key.
    let store = env.store();
    let report = store.start(None).await.unwrap();
    assert_eq!(report.state, VaultState::Sealed);
    assert_eq!(report.reason, Some("no_unlock_key"));
    assert_eq!(store.sealed_reason(), Some("no_unlock_key"));
    assert!(!store.system_available());
    assert!(matches!(
        put(&env.pool, &store, &r, &value(20)).await,
        Err(SecretError::Sealed)
    ));

    // Before start (the hub serves the store before the vault task runs).
    let early = env.store();
    assert!(matches!(
        put(&env.pool, &early, &r, &value(20)).await,
        Err(SecretError::Sealed)
    ));
    assert_eq!(env.stub_rows().await, 0);
    assert_eq!(env.vault_rows().await, 0);
}

#[tokio::test]
async fn get_system_before_start_never_notfound_for_vault_rows() {
    let env = Env::new().await;
    let started = env.store();
    started.start(Some(Key32::random())).await.unwrap();
    let r = sref("chan-1", "secret_json");
    put(&env.pool, &started, &r, &value(20)).await.unwrap();

    let early = env.store();
    assert!(matches!(
        early.get_system(&r).await,
        Err(SecretError::Sealed)
    ));
    assert!(matches!(
        early.has_system(&r).await,
        Err(SecretError::Sealed)
    ));
    // A field with no vault row falls back to the stub.
    let other = sref("chan-2", "secret_json");
    assert!(matches!(
        early.get_system(&other).await,
        Err(SecretError::NotFound)
    ));
    assert!(!early.has_system(&other).await.unwrap());
}

#[tokio::test]
async fn pipe_in_stub_owner_id_stays_in_stub() {
    let env = Env::new().await;
    let stub = env.stub();
    let odd = sref("a|b", "secret_json");
    let fine = sref("chan-1", "secret_json");
    let (odd_v, fine_v) = (value(20), value(20));
    put(&env.pool, &stub, &odd, &odd_v).await.unwrap();
    put(&env.pool, &stub, &fine, &fine_v).await.unwrap();

    let store = env.store();
    let report = store.start(Some(Key32::random())).await.unwrap();
    assert_eq!((report.migrated, report.failed), (1, 1));
    assert_eq!(env.stub_rows().await, 1);
    assert_eq!(get(&store, &odd).await, odd_v);
    assert_eq!(get(&store, &fine).await, fine_v);
    assert!(store.has_system(&odd).await.unwrap());
    // Such a field cannot be written under the SK, and never goes to the stub.
    assert!(put(&env.pool, &store, &odd, &value(20)).await.is_err());
    assert_eq!(env.stub_rows().await, 1);
    assert_eq!(store.rewrap_stub().await.unwrap(), 0);
}

/// Adds a key with value version 1 in the shared layer; returns the key id.
async fn add_value(
    env: &Env,
    store: &VaultStore,
    project_id: &str,
    name: &str,
    kind: &str,
    v: &str,
) -> String {
    let mut tx = env.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let key_id = ulid::Ulid::generate().to_string();
    repo::keys::insert(
        &mut tx,
        &KeyRow {
            id: key_id.clone(),
            project_id: project_id.to_owned(),
            name: name.to_owned(),
            kind: kind.to_owned(),
            exposure: "server_only".to_owned(),
            revealable: false,
            rotate_after_days: None,
            note: None,
            created_at: 1,
            created_by: "user:test".to_owned(),
            deleted_at: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    add_version(env, store, &key_id, 1, v, false).await;
    key_id
}

/// Appends a version of the key's shared layer, sealed as Task 10 seals it.
async fn add_version(
    env: &Env,
    store: &VaultStore,
    key_id: &str,
    version: u32,
    v: &str,
    tombstone: bool,
) {
    let keys = store.keys().unwrap();
    let mut tx = env.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let id = ulid::Ulid::generate().to_string();
    let sealed = envelope_seal(
        &keys.kek(),
        &aad::dek(&id, keys.mk_id()).unwrap(),
        &aad::value(key_id, None, version).unwrap(),
        v.as_bytes(),
    );
    repo::values::insert(
        &mut tx,
        &NewValue {
            id,
            key_id: key_id.to_owned(),
            env_id: None,
            version,
            ciphertext: sealed.ciphertext,
            wrapped_dek: sealed.wrapped_dek,
            mk_id: keys.mk_id().to_owned(),
            fp: fingerprint(&keys.fpk(), key_id, v.as_bytes())
                .unwrap()
                .to_vec(),
            is_empty: false,
            is_placeholder: false,
            tombstone,
            source: "ui".to_owned(),
            restored_from_version: None,
            created_at: i64::from(version),
            created_by: "user:test".to_owned(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn add_project(env: &Env) -> String {
    let project_id = ulid::Ulid::generate().to_string();
    let mut tx = env.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    repo::projects::insert(
        &mut tx,
        &ProjectRow {
            id: project_id.clone(),
            slug: "shop".to_owned(),
            name: "Shop".to_owned(),
            kind: "external".to_owned(),
            app_ref: None,
            policy: "{}".to_owned(),
            created_at: 1,
            archived_at: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    project_id
}

#[tokio::test]
async fn feed_pushes_secrets_not_plain() {
    let env = Env::new().await;
    let uk = Key32::random();
    let store = env.store();
    store
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    let project_id = add_project(&env).await;

    let long_secret = value(24);
    let short_secret = value(6);
    let plain = value(24);
    let system = value(24);
    add_value(
        &env,
        &store,
        &project_id,
        "PAYMENT_KEY",
        "secret",
        &long_secret,
    )
    .await;
    add_value(&env, &store, &project_id, "PIN", "secret", &short_secret).await;
    add_value(&env, &store, &project_id, "SITE_NAME", "plain", &plain).await;
    put(&env.pool, &store, &sref("chan-1", "secret_json"), &system)
        .await
        .unwrap();
    store.refresh_feed().await;

    let line = format!("a={long_secret} b={short_secret} c={plain} d={system}");
    let out = env.known.redact_known(&line).into_owned();
    assert!(!out.contains(&long_secret));
    assert!(!out.contains(&system));
    assert!(out.contains(&short_secret));
    assert!(out.contains(&plain));
    // The process-wide set is untouched by an injected target.
    assert!(
        KnownValues::global()
            .redact_known(&line)
            .contains(&long_secret)
    );

    // A sealed store clears the source.
    let sealed = env.store();
    sealed.start(Some(Key32::random())).await.unwrap();
    assert_eq!(sealed.state(), VaultState::Sealed);
    assert_eq!(env.known.redact_known(&line), line);

    // A new start with the right key feeds again.
    env.store().start(Some(uk)).await.unwrap();
    assert!(!env.known.redact_known(&line).contains(&long_secret));
}

#[tokio::test]
async fn render_env_not_set_up() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let t = EnvTargetRef {
        app: "shop".to_owned(),
        env: "prod".to_owned(),
    };
    assert!(matches!(
        store.render_env(&t).await,
        Err(SecretError::NotSetUp)
    ));
    assert!(matches!(
        store.mark_applied(&t, 1, "user:test").await,
        Err(SecretError::NotSetUp)
    ));
    assert!(matches!(
        store.env_state(&t).await,
        Err(SecretError::NotSetUp)
    ));
}

#[tokio::test]
async fn damaged_keyring_is_sealed_not_reinitialised() {
    let env = Env::new().await;
    let uk = Key32::random();
    env.store()
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    let meta_before: (String, String, Vec<u8>) =
        sqlx::query_as("SELECT mk_id, sk_id, mk_verifier FROM vault_meta")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    sqlx::query("DELETE FROM vault_keyring")
        .execute(&env.pool)
        .await
        .unwrap();

    let store = env.store();
    let report = store.start(Some(uk)).await.unwrap();
    assert_eq!(report.state, VaultState::Sealed);
    assert_eq!(report.reason, Some("keyring_damaged"));
    assert!(!store.system_available());
    assert_eq!(env.audits("vault.initialized").await, 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM vault_keyring").await, 0);
    let meta_after: (String, String, Vec<u8>) =
        sqlx::query_as("SELECT mk_id, sk_id, mk_verifier FROM vault_meta")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(meta_before, meta_after);
}

/// Ruling C43: a missing `vault_meta` row with keyring or value rows left is
/// damage, never a fresh Vault: sealed `keyring_damaged` with or without a
/// key, `Sealed` before start, and nothing written.
#[tokio::test]
async fn missing_meta_with_vault_rows_is_sealed_not_reinitialised() {
    // (a) Keyring rows left, meta gone.
    let env = Env::new().await;
    let uk = Key32::random();
    env.store()
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    sqlx::query("DELETE FROM vault_meta")
        .execute(&env.pool)
        .await
        .unwrap();
    let slots: Vec<(String, String, Vec<u8>)> =
        sqlx::query_as("SELECT slot, key_id, wrapped FROM vault_keyring ORDER BY slot, key_kind")
            .fetch_all(&env.pool)
            .await
            .unwrap();
    let before_start = env.store();
    assert_eq!(
        before_start.effective_state().await.unwrap(),
        VaultState::Sealed
    );
    let no_key = env.store();
    let report = no_key.start(None).await.unwrap();
    assert_eq!(report.state, VaultState::Sealed);
    assert_eq!(report.reason, Some("keyring_damaged"));
    let with_key = env.store();
    let report = with_key
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    assert_eq!(report.state, VaultState::Sealed);
    assert_eq!(report.reason, Some("keyring_damaged"));
    assert!(!report.initialized);
    let report = env.store().start(Some(Key32::random())).await.unwrap();
    assert_eq!(report.reason, Some("keyring_damaged"));
    assert_eq!(env.audits("vault.initialized").await, 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM vault_meta").await, 0);
    let after: Vec<(String, String, Vec<u8>)> =
        sqlx::query_as("SELECT slot, key_id, wrapped FROM vault_keyring ORDER BY slot, key_kind")
            .fetch_all(&env.pool)
            .await
            .unwrap();
    assert_eq!(slots, after);

    // (b) Only value rows left: still damage.
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    add_value(
        &env,
        &store,
        &project_id,
        "PAYMENT_KEY",
        "secret",
        &value(24),
    )
    .await;
    sqlx::query("DELETE FROM vault_keyring")
        .execute(&env.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM vault_meta")
        .execute(&env.pool)
        .await
        .unwrap();
    let report = env.store().start(Some(Key32::random())).await.unwrap();
    assert_eq!(report.state, VaultState::Sealed);
    assert_eq!(report.reason, Some("keyring_damaged"));
    assert_eq!(env.audits("vault.initialized").await, 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM vault_keyring").await, 0);
    assert_eq!(
        env.store().effective_state().await.unwrap(),
        VaultState::Sealed
    );
}

#[tokio::test]
async fn feed_rows_skip_tombstones_and_plain_and_split_deleted_keys() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let live = add_value(
        &env,
        &store,
        &project_id,
        "PAYMENT_KEY",
        "secret",
        &value(20),
    )
    .await;
    add_version(&env, &store, &live, 2, &value(20), false).await;
    let gone = add_value(&env, &store, &project_id, "OLD_KEY", "secret", &value(20)).await;
    add_version(&env, &store, &gone, 2, "", true).await;
    let revived = add_value(&env, &store, &project_id, "BACK_KEY", "secret", &value(20)).await;
    add_version(&env, &store, &revived, 2, "", true).await;
    add_version(&env, &store, &revived, 3, &value(20), false).await;
    add_value(&env, &store, &project_id, "SITE_NAME", "plain", &value(20)).await;
    let deleted = add_value(&env, &store, &project_id, "DROPPED", "secret", &value(20)).await;
    sqlx::query("UPDATE vault_keys SET deleted_at = 5 WHERE id = ?")
        .bind(&deleted)
        .execute(&env.pool)
        .await
        .unwrap();

    let deleted_gone =
        add_value(&env, &store, &project_id, "DROPPED_2", "secret", &value(20)).await;
    add_version(&env, &store, &deleted_gone, 2, "", true).await;
    sqlx::query("UPDATE vault_keys SET deleted_at = 6 WHERE id = ?")
        .bind(&deleted_gone)
        .execute(&env.pool)
        .await
        .unwrap();

    let mut c = env.pool.acquire().await.unwrap();
    let mut got: Vec<(String, u32, bool)> = Vec::new();
    for deleted in [false, true] {
        let rows: Vec<_> = repo::values::feed_rows(&mut c, deleted)
            .try_collect()
            .await
            .unwrap();
        got.extend(rows.into_iter().map(|r| (r.key_id, r.version, deleted)));
    }
    // Live keys (newest first), then the deleted key; a deleted key whose top
    // version is a tombstone feeds nothing.
    assert_eq!(
        got,
        vec![(revived, 3, false), (live, 2, false), (deleted, 1, true)]
    );
}

/// Values written in the same second come out highest id first (the
/// `id DESC` tie-break), whatever order they were written in (C38 review).
#[tokio::test]
async fn feed_rows_break_created_at_ties_by_id_desc() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    // Every `add_value` row has created_at = 1.
    for name in ["A_KEY", "B_KEY", "C_KEY", "D_KEY"] {
        add_value(&env, &store, &project_id, name, "secret", &value(20)).await;
    }
    let mut c = env.pool.acquire().await.unwrap();
    let rows: Vec<_> = repo::values::feed_rows(&mut c, false)
        .try_collect()
        .await
        .unwrap();
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|r| r.created_at == 1));
    let got: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let mut want = got.clone();
    want.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(got, want);
}

#[tokio::test]
async fn deleted_key_stays_masked_but_ranks_below_live_values() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let dropped = value(24);
    let dropped_id = add_value(&env, &store, &project_id, "DROPPED", "secret", &value(24)).await;
    add_version(&env, &store, &dropped_id, 2, &dropped, false).await;
    sqlx::query("UPDATE vault_keys SET deleted_at = 5 WHERE id = ?")
        .bind(&dropped_id)
        .execute(&env.pool)
        .await
        .unwrap();
    store.refresh_feed().await;
    // Deleting a key revokes nothing: its value is still masked.
    let line = format!("x={dropped}");
    assert!(!env.known.redact_known(&line).contains(&dropped));

    // Older live values that leave less of the byte budget than the deleted
    // value needs: the newer deleted value is the one left out. Each filler
    // is at most `MAX_VALUE_LEN`, so 128 of them reach `MAX_BYTES`.
    let (max_bytes, max_len) = (
        aio_ops_vault::feed::MAX_BYTES,
        aio_ops_vault::feed::MAX_VALUE_LEN,
    );
    let mut fillers = Vec::new();
    for i in 0..max_bytes / max_len {
        let len = if i == 0 { max_len - 10 } else { max_len };
        let v = value(len);
        add_value(&env, &store, &project_id, &format!("BIG_{i}"), "secret", &v).await;
        fillers.push(v);
    }
    store.refresh_feed().await;
    assert_eq!(env.known.redact_known(&line), line);
    for v in &fillers {
        assert!(!env.known.redact_known(&format!("y={v}")).contains(v));
    }
}

/// Feeds 127 full-size fillers written at `filler_at`, one value written at
/// `value_at` and one system secret written at `system_at`, all of
/// `MAX_VALUE_LEN` bytes: one more than the byte cap holds, so the one that
/// ranks last is left out. Returns whether (value, system secret) are masked.
async fn masked_when_one_is_left_out(
    filler_at: i64,
    value_at: i64,
    system_at: i64,
) -> (bool, bool) {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let (max_bytes, max_len) = (
        aio_ops_vault::feed::MAX_BYTES,
        aio_ops_vault::feed::MAX_VALUE_LEN,
    );
    for i in 0..max_bytes / max_len - 1 {
        add_value(
            &env,
            &store,
            &project_id,
            &format!("BIG_{i}"),
            "secret",
            &value(max_len),
        )
        .await;
    }
    // `created_at` is not bound into the ciphertext, so it can be set here.
    sqlx::query("UPDATE vault_values SET created_at = ?")
        .bind(filler_at)
        .execute(&env.pool)
        .await
        .unwrap();
    let v = value(max_len);
    let key = add_value(&env, &store, &project_id, "PAYMENT_KEY", "secret", &v).await;
    sqlx::query("UPDATE vault_values SET created_at = ? WHERE key_id = ?")
        .bind(value_at)
        .bind(&key)
        .execute(&env.pool)
        .await
        .unwrap();
    let s = value(max_len);
    put(&env.pool, &store, &sref("chan-1", "secret_json"), &s)
        .await
        .unwrap();
    sqlx::query("UPDATE vault_system_secrets SET created_at = ?")
        .bind(system_at)
        .execute(&env.pool)
        .await
        .unwrap();
    store.refresh_feed().await;
    let masked = |x: &str| !env.known.redact_known(&format!("x={x};")).contains(x);
    (masked(&v), masked(&s))
}

/// A system secret merges into the live values by `created_at`: one written
/// between two values ranks between them, and one written at the same second
/// as a value ranks after it.
#[tokio::test]
async fn system_secrets_merge_into_values_by_time() {
    // Fillers newest, then the system secret, then the value: the value is out.
    assert_eq!(masked_when_one_is_left_out(30, 10, 20).await, (false, true));
    // Fillers newest, then the value, then the system secret: the secret is out.
    assert_eq!(masked_when_one_is_left_out(30, 20, 10).await, (true, false));
    // A tie: the value first, so the system secret is out.
    assert_eq!(masked_when_one_is_left_out(30, 20, 20).await, (true, false));
}

/// The feed order across its three sources when the byte cap bites: a system
/// secret (newer than every value) first, then live values newest first, then
/// a stub secret the rewrap left behind, then a deleted key's value.
#[tokio::test]
async fn feed_order_across_sources_when_the_byte_cap_bites() {
    let env = Env::new().await;
    let stub_ref = sref("a|b", "secret_json");
    let (max_bytes, max_len) = (
        aio_ops_vault::feed::MAX_BYTES,
        aio_ops_vault::feed::MAX_VALUE_LEN,
    );
    // The system secret takes 24 bytes first, so one 8 KiB filler no longer
    // fits; the stub value then fills the budget exactly.
    let stub_v = value(max_len - 24);
    put(&env.pool, &env.stub(), &stub_ref, &stub_v)
        .await
        .unwrap();
    let store = env.store();
    let report = store.start(Some(Key32::random())).await.unwrap();
    assert_eq!(report.failed, 1);
    let project_id = add_project(&env).await;
    let dropped = value(24);
    let dropped_id = add_value(&env, &store, &project_id, "DROPPED", "secret", &dropped).await;
    sqlx::query("UPDATE vault_keys SET deleted_at = 5 WHERE id = ?")
        .bind(&dropped_id)
        .execute(&env.pool)
        .await
        .unwrap();
    let mut fillers = Vec::new();
    for i in 0..max_bytes / max_len {
        let v = value(max_len);
        add_value(&env, &store, &project_id, &format!("BIG_{i}"), "secret", &v).await;
        fillers.push(v);
    }
    let system = value(24);
    put(&env.pool, &store, &sref("chan-1", "secret_json"), &system)
        .await
        .unwrap();
    store.refresh_feed().await;

    let masked = |v: &str| !env.known.redact_known(&format!("x={v};")).contains(v);
    assert!(masked(&system), "the newest system secret ranks first");
    assert_eq!(
        fillers.iter().filter(|v| !masked(v)).count(),
        1,
        "exactly one filler is left out"
    );
    assert!(masked(&stub_v), "the stub secret ranks before deleted keys");
    assert!(!masked(&dropped), "a deleted key's value ranks last");
}

/// Spec §5.5 and ruling C25: a value over `MAX_VALUE_LEN` (8 KiB) is never
/// fed, by the full refresh or by `feed_one`, so one large secret cannot make
/// every matcher rebuild slow (64 KiB took about 160 s in a debug build).
#[tokio::test]
async fn oversize_values_are_not_fed_and_feeding_stays_fast() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let max = aio_ops_vault::feed::MAX_VALUE_LEN;
    // A long run of one byte: the slow shape for the automaton build.
    let huge = "a".repeat(64 * 1024);
    let at_cap = value(max);
    let over_cap = value(max + 1);
    let normal = value(24);
    add_value(&env, &store, &project_id, "HUGE_KEY", "secret", &huge).await;
    add_value(&env, &store, &project_id, "AT_CAP", "secret", &at_cap).await;
    add_value(&env, &store, &project_id, "OVER_CAP", "secret", &over_cap).await;
    add_value(&env, &store, &project_id, "PAYMENT_KEY", "secret", &normal).await;

    let started = std::time::Instant::now();
    store.refresh_feed().await;
    let late = value(24);
    store.feed_one(huge.as_bytes()).await;
    store.feed_one(over_cap.as_bytes()).await;
    store.feed_one(late.as_bytes()).await;
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(5),
        "feeding took {took:?}"
    );

    let masked = |v: &str| !env.known.redact_known(&format!("x={v};")).contains(v);
    assert!(masked(&normal));
    assert!(masked(&late));
    assert!(masked(&at_cap));
    assert!(!masked(&over_cap));
    assert!(!masked(&huge));
}

/// `feed_one` masks a value written after the last full refresh at once, and
/// keeps what was fed before.
#[tokio::test]
async fn feed_one_masks_a_just_written_value() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let older = value(24);
    add_value(&env, &store, &project_id, "PAYMENT_KEY", "secret", &older).await;
    store.refresh_feed().await;

    let fresh = value(24);
    add_value(&env, &store, &project_id, "API_TOKEN", "secret", &fresh).await;
    let line = format!("x={fresh} y={older}");
    // Written but not fed yet: not masked.
    assert!(env.known.redact_known(&line).contains(&fresh));
    store.feed_one(fresh.as_bytes()).await;
    let out = env.known.redact_known(&line).into_owned();
    assert!(!out.contains(&fresh));
    assert!(!out.contains(&older));
}

/// Ruling C41: `feed_many` adds a batch with one matcher rebuild, keeps the
/// earlier set, and skips values the feed never takes without a rebuild.
#[tokio::test]
async fn feed_many_masks_a_batch_with_one_rebuild() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let older = value(24);
    add_value(&env, &store, &project_id, "PAYMENT_KEY", "secret", &older).await;
    store.refresh_feed().await;

    let batch: Vec<String> = (0..20).map(|_| value(24)).collect();
    let before = store.feed_rebuilds();
    store.feed_many(batch.iter().map(|v| v.as_bytes())).await;
    assert_eq!(store.feed_rebuilds() - before, 1);
    for v in batch.iter().chain([&older]) {
        assert!(
            !env.known
                .redact_known(&format!("x={v};"))
                .contains(v.as_str())
        );
    }
    // The same batch again (a re-import), repeated within itself: still
    // exactly one rebuild (C46: no timing difference for values already
    // fed), and the set holds each value once.
    let before = store.feed_rebuilds();
    store
        .feed_many(batch.iter().chain(batch.iter()).map(|v| v.as_bytes()))
        .await;
    assert_eq!(store.feed_rebuilds() - before, 1);
    for v in batch.iter().chain([&older]) {
        assert!(
            !env.known
                .redact_known(&format!("x={v};"))
                .contains(v.as_str())
        );
    }
    assert_eq!(
        format!("{:?}", env.known),
        format!("KnownValues {{ values: {} }}", batch.len() + 1)
    );
    // Nothing the feed takes (a property of the caller's own value): no
    // rebuild at all.
    let before = store.feed_rebuilds();
    store.feed_many([b"short".as_slice()]).await;
    store.feed_one(b"tiny").await;
    assert_eq!(store.feed_rebuilds(), before);
}

/// Rebuilds run off the async worker and are serialised: concurrent
/// `feed_one` calls all land, none lost to a racing rebuild.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_feeds_lose_no_value() {
    let env = Env::new().await;
    let store = Arc::new(env.store());
    store.start(Some(Key32::random())).await.unwrap();
    let vals: Vec<String> = (0..16).map(|_| value(24)).collect();
    let tasks: Vec<_> = vals
        .iter()
        .cloned()
        .map(|v| {
            let store = store.clone();
            tokio::spawn(async move { store.feed_one(v.as_bytes()).await })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    for v in &vals {
        assert!(
            !env.known
                .redact_known(&format!("x={v};"))
                .contains(v.as_str()),
            "a concurrently fed value was lost"
        );
    }
}

#[tokio::test]
async fn put_system_after_start_is_masked_at_once() {
    let env = Env::new().await;
    let store = env.store();
    store.start(Some(Key32::random())).await.unwrap();
    let project_id = add_project(&env).await;
    let older = value(24);
    add_value(&env, &store, &project_id, "PAYMENT_KEY", "secret", &older).await;
    store.refresh_feed().await;

    let fresh = value(24);
    put(&env.pool, &store, &sref("chan-1", "secret_json"), &fresh)
        .await
        .unwrap();
    // No refresh_feed: the new value and the earlier set are both masked.
    let line = format!("x={fresh} y={older}");
    let out = env.known.redact_known(&line).into_owned();
    assert!(!out.contains(&fresh));
    assert!(!out.contains(&older));
}

#[tokio::test]
async fn effective_state_before_start() {
    let env = Env::new().await;
    let early = env.store();
    assert_eq!(early.effective_state().await.unwrap(), VaultState::NotSetUp);
    assert_eq!(early.effective_sealed_reason().await.unwrap(), None);

    let uk = Key32::random();
    let started = env.store();
    started
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    assert_eq!(
        started.effective_state().await.unwrap(),
        VaultState::NeedsRecoveryKit
    );

    // A keyring exists but this store has not started.
    let pending = env.store();
    assert_eq!(pending.state(), VaultState::NotSetUp);
    assert_eq!(pending.effective_state().await.unwrap(), VaultState::Sealed);
    assert_eq!(
        pending.effective_sealed_reason().await.unwrap(),
        Some("starting")
    );
    pending.start(Some(uk)).await.unwrap();
    assert_eq!(pending.effective_state().await.unwrap(), pending.state());
    assert_eq!(pending.effective_sealed_reason().await.unwrap(), None);

    let no_key = env.store();
    no_key.start(None).await.unwrap();
    assert_eq!(no_key.effective_state().await.unwrap(), VaultState::Sealed);
    assert_eq!(
        no_key.effective_sealed_reason().await.unwrap(),
        Some("no_unlock_key")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_during_rewrap_never_miss() {
    let env = Env::new().await;
    let stub = env.stub();
    let refs: Vec<SystemSecretRef> = (0..40)
        .map(|i| sref(&format!("chan-{i:03}"), "secret_json"))
        .collect();
    let mut vals = Vec::new();
    for r in &refs {
        let v = value(20);
        put(&env.pool, &stub, r, &v).await.unwrap();
        vals.push(v);
    }
    let store = Arc::new(env.store());
    store.load_keyring(Some(Key32::random())).await.unwrap();

    let rewrapper = {
        let store = store.clone();
        tokio::spawn(async move { store.rewrap_stub().await.unwrap() })
    };
    let mut reads = 0u32;
    // Bounded: stop once the rewrap is done, or after 20,000 reads.
    while !rewrapper.is_finished() && reads < 20_000 {
        for (r, v) in refs.iter().zip(&vals) {
            let got = store.get_system(r).await.unwrap();
            assert_eq!(got.expose(), v.as_bytes());
            assert!(store.has_system(r).await.unwrap());
            reads += 1;
        }
    }
    assert_eq!(rewrapper.await.unwrap(), 40);
    assert_eq!(env.stub_rows().await, 0);
    for (r, v) in refs.iter().zip(&vals) {
        assert_eq!(get(store.as_ref(), r).await, *v);
    }
}

#[tokio::test]
async fn mark_ready_moves_only_needs_recovery_kit_to_unlocked() {
    let env = Env::new().await;
    // Not set up: nothing to mark.
    let none = env.store();
    none.start(None).await.unwrap();
    assert!(!none.mark_ready());
    assert_eq!(none.state(), VaultState::NotSetUp);

    let uk = Key32::random();
    let store = env.store();
    store
        .start(Some(Key32::from_slice(uk.expose()).unwrap()))
        .await
        .unwrap();
    let mk_id = store.keys().unwrap().mk_id().to_owned();
    let mut events = store.subscribe();
    assert!(store.mark_ready());
    assert_eq!(store.state(), VaultState::Unlocked);
    assert_eq!(store.effective_state().await.unwrap(), VaultState::Unlocked);
    assert_eq!(store.sealed_reason(), None);
    // Same keys, no new event (start already sent `Unlocked`).
    assert_eq!(store.keys().unwrap().mk_id(), mk_id);
    assert!(events.try_recv().is_err());
    // Already unlocked: a no-op.
    assert!(!store.mark_ready());
    assert_eq!(store.state(), VaultState::Unlocked);

    // Sealed: stays sealed.
    let sealed = env.store();
    sealed.start(None).await.unwrap();
    assert!(!sealed.mark_ready());
    assert_eq!(sealed.state(), VaultState::Sealed);
    assert!(sealed.keys().is_err());
}
