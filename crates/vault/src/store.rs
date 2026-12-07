//! [`VaultStore`]: the real [`SecretStore`]. It loads or creates the keyring at
//! startup, moves the stub's system secrets under the system key (SK), keeps
//! system secrets in `vault_system_secrets` and feeds the redaction matcher.
//!
//! Per state (spec §16.1):
//! - `NotSetUp` (no unlock key and no keyring): system secrets use the
//!   [`LocalSealedStore`] stub held inside.
//! - `NeedsRecoveryKit` / `Unlocked`: system secrets live under the SK; the stub
//!   is only read (rows the rewrap has not moved yet), never written.
//! - `Sealed` (a keyring exists but the unlock key is missing or wrong): system
//!   secrets that live under the SK answer [`SecretError::Sealed`]; nothing is
//!   written to the stub.

use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use aio_ops_audit::{Actor, Audit, AuditEntry, AuditResult, LocalKey};
use aio_ops_core::Clock;
use aio_ops_db::sqlx::{SqliteConnection, SqlitePool};
use aio_ops_redact::KnownValues;
use aio_ops_secrets::{
    EnvTargetRef, EnvTargetState, LocalSealedStore, OwnerKind, RenderReceipt, SecretError,
    SecretStore, SecretValue, SystemSecretRef, VaultEvent, VaultState,
};
use serde_json::json;
use tokio::sync::broadcast;

use crate::aad;
use crate::crypto::{Key32, envelope_seal};
use crate::feed;
use crate::keyring::{self, KeyringError, Keys};
use crate::repo::meta::{self, MetaState};
use crate::repo::system::{self, SysRow};

/// Sealed reason: the unlock key does not open this keyring (for example a
/// database restored on another host). Fix with `aio-ops vault recover`.
pub const REASON_WRONG_UNLOCK_KEY: &str = "wrong_unlock_key";
/// Sealed reason: a keyring exists but no unlock key was given.
pub const REASON_NO_UNLOCK_KEY: &str = "no_unlock_key";
/// Sealed reason: a keyring row is missing or malformed.
pub const REASON_KEYRING_DAMAGED: &str = "keyring_damaged";

/// Versions kept per system secret field.
const KEEP_VERSIONS: i64 = 5;
/// `created_by` of rows the Vault writes on its own.
const SYSTEM_BY: &str = "system:vault";

/// The outcome of [`VaultStore::start`] (or [`VaultStore::load_keyring`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReport {
    pub state: VaultState,
    /// True when this start created the keyring.
    pub initialized: bool,
    /// Stub groups moved under the SK by this start.
    pub migrated: u32,
    /// Why the Vault is sealed (one of the `REASON_*` constants), else `None`.
    pub reason: Option<&'static str>,
}

struct Inner {
    state: VaultState,
    keys: Option<Arc<Keys>>,
    reason: Option<&'static str>,
}

type Hook = Arc<dyn Fn(VaultEvent) + Send + Sync>;

/// The real secret store. Build it with [`VaultStore::new`] (no I/O), install
/// it, then call [`VaultStore::start`].
pub struct VaultStore {
    pool: SqlitePool,
    audit: Arc<Audit>,
    clock: Arc<dyn Clock>,
    stub: LocalSealedStore,
    known: &'static KnownValues,
    inner: RwLock<Inner>,
    events: broadcast::Sender<VaultEvent>,
    hook: RwLock<Option<Hook>>,
}

fn db_err(e: aio_ops_db::sqlx::Error) -> SecretError {
    SecretError::Db(e.to_string())
}

fn system_entry(action: &str, summary: serde_json::Value) -> AuditEntry {
    let actor = Actor::system("vault");
    AuditEntry {
        actor_kind: actor.kind,
        actor_id: actor.id,
        ip: None,
        user_agent: None,
        action: action.to_owned(),
        target: None,
        summary,
        result: AuditResult::Ok,
    }
}

fn ref_fields(r: &SystemSecretRef) -> serde_json::Value {
    json!({
        "owner_kind": r.owner_kind.as_str(),
        "owner_id": r.owner_id,
        "field": r.field,
    })
}

/// Seals `plain` for row `id` under the SKEK. [`SecretError::Crypto`] when the
/// owner id or field cannot be bound (empty or containing `|`).
fn seal_system(
    keys: &Keys,
    id: &str,
    r: &SystemSecretRef,
    version: u32,
    plain: &[u8],
) -> Result<crate::crypto::Envelope, SecretError> {
    let dek_aad = aad::dek(id, keys.sk_id()).map_err(|_| SecretError::Crypto)?;
    let value_aad = aad::sys(r.owner_kind.as_str(), &r.owner_id, &r.field, version)
        .map_err(|_| SecretError::Crypto)?;
    Ok(envelope_seal(&keys.skek(), &dek_aad, &value_aad, plain))
}

fn version_u32(v: i64) -> Result<u32, SecretError> {
    u32::try_from(v).map_err(|_| SecretError::Db("version out of range".to_owned()))
}

impl VaultStore {
    /// Synchronous, no I/O. Initial state `NotSetUp`; redaction goes to
    /// [`KnownValues::global`] unless [`VaultStore::with_known`] says otherwise.
    #[must_use]
    pub fn new(
        key: Arc<LocalKey>,
        pool: SqlitePool,
        audit: Arc<Audit>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            stub: LocalSealedStore::new(key, pool.clone()),
            pool,
            audit,
            clock,
            known: KnownValues::global(),
            inner: RwLock::new(Inner {
                state: VaultState::NotSetUp,
                keys: None,
                reason: None,
            }),
            events,
            hook: RwLock::new(None),
        }
    }

    /// Feeds redaction into `known` instead of the process-wide set.
    #[must_use]
    pub fn with_known(mut self, known: &'static KnownValues) -> Self {
        self.known = known;
        self
    }

    // The state is only ever replaced whole, so a poisoned lock is safe to recover.
    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, state: VaultState, keys: Option<Arc<Keys>>, reason: Option<&'static str>) {
        *self.write() = Inner {
            state,
            keys,
            reason,
        };
    }

    fn loaded(&self) -> Option<Arc<Keys>> {
        self.read().keys.clone()
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// The unwrapped keys. [`SecretError::Sealed`] when sealed,
    /// [`SecretError::NotSetUp`] otherwise when no keys are loaded.
    ///
    /// # Errors
    /// As above.
    pub fn keys(&self) -> Result<Arc<Keys>, SecretError> {
        let inner = self.read();
        match (&inner.keys, inner.state) {
            (Some(k), _) => Ok(k.clone()),
            (None, VaultState::Sealed) => Err(SecretError::Sealed),
            (None, _) => Err(SecretError::NotSetUp),
        }
    }

    /// Why the Vault is sealed (a `REASON_*` constant), else `None`.
    #[must_use]
    pub fn sealed_reason(&self) -> Option<&'static str> {
        self.read().reason
    }

    /// A sender on the store's event channel (what [`SecretStore::subscribe`]
    /// listens to). Prefer [`VaultStore::emit`], which also runs the hook.
    #[must_use]
    pub fn sender(&self) -> broadcast::Sender<VaultEvent> {
        self.events.clone()
    }

    /// Sets the function every emitted event is also passed to (the server
    /// forwards `Sealed` to `hub.events()` with it).
    pub fn emit_hook(&self, f: Arc<dyn Fn(VaultEvent) + Send + Sync>) {
        *self.hook.write().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// Sends `e` to subscribers and to the hook.
    pub fn emit(&self, e: VaultEvent) {
        // No subscriber is not an error.
        let _ = self.events.send(e.clone());
        let hook = self.hook.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(h) = hook {
            h(e);
        }
    }

    /// Startup: [`VaultStore::load_keyring`], then (when keys are loaded)
    /// [`VaultStore::rewrap_stub`], then [`VaultStore::refresh_feed`]. Sends
    /// `Unlocked` when keys were loaded and `Sealed` when the Vault is sealed.
    ///
    /// # Errors
    /// [`SecretError::Db`] when the database fails; a wrong or missing unlock
    /// key is a `Sealed` report, not an error.
    pub async fn start(&self, uk: Option<Key32>) -> Result<StartReport, SecretError> {
        let mut report = self.load_keyring(uk).await?;
        if self.loaded().is_some() {
            match self.rewrap_stub().await {
                Ok(n) => report.migrated = n,
                Err(e) => tracing::warn!(
                    error = %e,
                    "stub secrets not migrated; the next start retries"
                ),
            }
        }
        self.refresh_feed().await;
        match report.state {
            VaultState::Sealed => self.emit(VaultEvent::Sealed),
            VaultState::NeedsRecoveryKit | VaultState::Unlocked => {
                self.emit(VaultEvent::Unlocked);
            }
            VaultState::NotSetUp => {}
        }
        Ok(report)
    }

    /// The keyring step of [`VaultStore::start`] alone (no rewrap, no feed, no
    /// event):
    /// - no unlock key: `Sealed` (`no_unlock_key`) when a keyring exists, else
    ///   `NotSetUp`;
    /// - no keyring: creates it and appends `vault.initialized` in one
    ///   `BEGIN IMMEDIATE` transaction → `NeedsRecoveryKit`;
    /// - a keyring: loads it → `Unlocked` when its state is `ready`, else
    ///   `NeedsRecoveryKit`; a foreign key → `Sealed` (`wrong_unlock_key`) with
    ///   nothing written.
    ///
    /// # Errors
    /// [`SecretError::Db`].
    pub async fn load_keyring(&self, uk: Option<Key32>) -> Result<StartReport, SecretError> {
        let Some(uk) = uk else {
            let mut c = self.pool.acquire().await.map_err(db_err)?;
            let has_keyring = meta::get(&mut c).await.map_err(db_err)?.is_some();
            drop(c);
            return Ok(if has_keyring {
                self.sealed(REASON_NO_UNLOCK_KEY)
            } else {
                self.set(VaultState::NotSetUp, None, None);
                StartReport {
                    state: VaultState::NotSetUp,
                    initialized: false,
                    migrated: 0,
                    reason: None,
                }
            });
        };
        let now = self.now();
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_err)?;
        let (keys, initialized, ready) = match meta::get(&mut tx).await.map_err(db_err)? {
            None => {
                let keys = keyring::init(&mut tx, &uk, now, SYSTEM_BY)
                    .await
                    .map_err(|e| SecretError::Db(e.to_string()))?;
                self.audit
                    .append_in(
                        &mut tx,
                        system_entry(
                            "vault.initialized",
                            json!({ "mode": "auto", "slots": ["unlock"] }),
                        ),
                    )
                    .await
                    .map_err(|e| SecretError::Db(e.to_string()))?;
                tx.commit().await.map_err(db_err)?;
                (keys, true, false)
            }
            Some(row) => {
                let loaded = keyring::load(&mut tx, &uk).await;
                // Read only: nothing to keep.
                let _ = tx.rollback().await;
                match loaded {
                    Ok(Some(keys)) => (keys, false, row.state == MetaState::Ready),
                    Err(KeyringError::WrongUnlockKey) => {
                        tracing::warn!("the unlock key does not open this vault; sealed");
                        return Ok(self.sealed(REASON_WRONG_UNLOCK_KEY));
                    }
                    Err(KeyringError::Db(e)) => return Err(db_err(e)),
                    Ok(None) | Err(_) => {
                        tracing::warn!("the vault keyring is damaged; sealed");
                        return Ok(self.sealed(REASON_KEYRING_DAMAGED));
                    }
                }
            }
        };
        let state = if ready {
            VaultState::Unlocked
        } else {
            VaultState::NeedsRecoveryKit
        };
        self.set(state, Some(Arc::new(keys)), None);
        Ok(StartReport {
            state,
            initialized,
            migrated: 0,
            reason: None,
        })
    }

    fn sealed(&self, reason: &'static str) -> StartReport {
        self.set(VaultState::Sealed, None, Some(reason));
        StartReport {
            state: VaultState::Sealed,
            initialized: false,
            migrated: 0,
            reason: Some(reason),
        }
    }

    /// Moves every stub group under the SK, one `BEGIN IMMEDIATE` transaction
    /// per `(owner_kind, owner_id, field)`: open every version with the stub,
    /// write it to `vault_system_secrets` keeping its version number, delete
    /// the stub rows and append `vault.legacy_migrated`. A group that fails is
    /// logged (ids only) and left in the stub for the next run; a group whose
    /// owner kind is unknown or whose owner id or field cannot be bound (empty
    /// or containing `|`) stays in the stub for good and is still read from
    /// there. Returns the number of groups moved.
    ///
    /// # Errors
    /// [`SecretError::Sealed`] / [`SecretError::NotSetUp`] without keys;
    /// [`SecretError::Db`] when the stub cannot be listed.
    pub async fn rewrap_stub(&self) -> Result<u32, SecretError> {
        let keys = self.keys()?;
        let groups = {
            let mut c = self.pool.acquire().await.map_err(db_err)?;
            LocalSealedStore::stub_groups(&mut c).await?
        };
        let mut moved = 0;
        for g in groups {
            let bindable = g
                .to_ref()
                .filter(|r| aad::sys(r.owner_kind.as_str(), &r.owner_id, &r.field, 1).is_ok());
            let Some(r) = bindable else {
                tracing::warn!(
                    owner_kind = %g.owner_kind,
                    owner_id = %g.owner_id,
                    field = %g.field,
                    "stub secret left in the stub: its owner cannot be bound under the system key"
                );
                continue;
            };
            match self.rewrap_group(&keys, &r).await {
                Ok(true) => moved += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!(
                    owner_kind = r.owner_kind.as_str(),
                    owner_id = %r.owner_id,
                    field = %r.field,
                    error = %e,
                    "stub secret not migrated; the next run retries"
                ),
            }
        }
        Ok(moved)
    }

    async fn rewrap_group(&self, keys: &Keys, r: &SystemSecretRef) -> Result<bool, SecretError> {
        let kind = r.owner_kind.as_str();
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_err)?;
        let stub = self.stub.stub_versions(&mut tx, r).await?;
        if stub.is_empty() {
            return Ok(false);
        }
        let existing = system::versions(&mut tx, kind, &r.owner_id, &r.field)
            .await
            .map_err(db_err)?;
        let vault_max = existing.last().map_or(0, |e| e.0);
        // created_at of the next version above `v`, from either table.
        let next_created = |v: i64| {
            let s = stub
                .iter()
                .find(|s| i64::from(s.version) > v)
                .map(|s| (i64::from(s.version), s.created_at));
            let e = existing.iter().find(|e| e.0 > v).copied();
            match (s, e) {
                (Some(a), Some(b)) => Some(if a.0 < b.0 { a.1 } else { b.1 }),
                (a, b) => a.or(b).map(|x| x.1),
            }
        };
        for sv in &stub {
            let v = i64::from(sv.version);
            if existing.iter().any(|e| e.0 == v) {
                continue;
            }
            let id = ulid::Ulid::generate().to_string();
            let sealed = seal_system(keys, &id, r, sv.version, sv.value.expose())?;
            let row = SysRow {
                id,
                owner_kind: kind.to_owned(),
                owner_id: r.owner_id.clone(),
                field: r.field.clone(),
                version: v,
                ciphertext: sealed.ciphertext,
                wrapped_dek: sealed.wrapped_dek,
                sk_id: keys.sk_id().to_owned(),
                created_at: sv.created_at,
                created_by: sv.created_by.clone(),
                superseded_at: next_created(v),
            };
            if row.superseded_at.is_none() && v > vault_max {
                // The new top version: older live rows become superseded.
                system::insert(&mut tx, &row).await.map_err(db_err)?;
            } else {
                system::insert_as_is(&mut tx, &row).await.map_err(db_err)?;
            }
        }
        system::prune_keep(&mut tx, kind, &r.owner_id, &r.field, KEEP_VERSIONS)
            .await
            .map_err(db_err)?;
        LocalSealedStore::delete_stub_group(&mut tx, r).await?;
        self.audit
            .append_in(
                &mut tx,
                system_entry("vault.legacy_migrated", ref_fields(r)),
            )
            .await
            .map_err(|e| SecretError::Db(e.to_string()))?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    /// Pushes the current secret values to the redaction matcher (spec §5.5);
    /// clears the Vault's source when no keys are loaded. A database failure
    /// keeps the previous set and is logged.
    pub async fn refresh_feed(&self) {
        let Some(keys) = self.loaded() else {
            self.known.replace_source(feed::SOURCE, Vec::new());
            return;
        };
        let collected = match self.pool.acquire().await {
            Ok(mut c) => feed::collect(&mut c, &keys, &self.stub).await,
            Err(e) => Err(db_err(e)),
        };
        match collected {
            Ok(values) => self.known.replace_source(feed::SOURCE, values),
            Err(e) => tracing::warn!(error = %e, "vault redaction feed not refreshed"),
        }
    }

    async fn put_vault(
        &self,
        db: &mut SqliteConnection,
        keys: &Keys,
        r: &SystemSecretRef,
        v: &SecretValue,
        created_by: &str,
    ) -> Result<u32, SecretError> {
        let kind = r.owner_kind.as_str();
        let vault_max = system::versions(db, kind, &r.owner_id, &r.field)
            .await
            .map_err(db_err)?
            .last()
            .map_or(0, |e| e.0);
        let stub_max = LocalSealedStore::stub_max_version(db, r)
            .await?
            .map_or(0, i64::from);
        let version = vault_max.max(stub_max) + 1;
        let version_u = version_u32(version)?;
        let id = ulid::Ulid::generate().to_string();
        let sealed = seal_system(keys, &id, r, version_u, v.expose())?;
        system::insert(
            db,
            &SysRow {
                id,
                owner_kind: kind.to_owned(),
                owner_id: r.owner_id.clone(),
                field: r.field.clone(),
                version,
                ciphertext: sealed.ciphertext,
                wrapped_dek: sealed.wrapped_dek,
                sk_id: keys.sk_id().to_owned(),
                created_at: self.now(),
                created_by: created_by.to_owned(),
                superseded_at: None,
            },
        )
        .await
        .map_err(db_err)?;
        system::prune_keep(db, kind, &r.owner_id, &r.field, KEEP_VERSIONS)
            .await
            .map_err(db_err)?;
        Ok(version_u)
    }

    async fn latest_row(&self, r: &SystemSecretRef) -> Result<Option<SysRow>, SecretError> {
        let mut c = self.pool.acquire().await.map_err(db_err)?;
        system::latest(&mut c, r.owner_kind.as_str(), &r.owner_id, &r.field)
            .await
            .map_err(db_err)
    }
}

#[async_trait::async_trait]
impl SecretStore for VaultStore {
    fn state(&self) -> VaultState {
        self.read().state
    }

    /// False only when sealed; in `NotSetUp` the stub serves system secrets.
    fn system_available(&self) -> bool {
        self.read().state != VaultState::Sealed
    }

    /// Under the SK once keys are loaded (version = max(vault, stub) + 1, keep
    /// 5); the stub only while no keyring exists; [`SecretError::Sealed`] when a
    /// keyring exists but its keys are not loaded (including before `start`).
    /// An owner id or field that is empty or contains `|` cannot be bound under
    /// the SK and gives [`SecretError::Crypto`].
    async fn put_system(
        &self,
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
        v: SecretValue,
        created_by: &str,
    ) -> Result<u32, SecretError> {
        if let Some(keys) = self.loaded() {
            return self.put_vault(db, &keys, r, &v, created_by).await;
        }
        if self.state() == VaultState::Sealed || meta::get(db).await.map_err(db_err)?.is_some() {
            return Err(SecretError::Sealed);
        }
        self.stub.put_system(db, r, v, created_by).await
    }

    /// The newest `vault_system_secrets` version, else the stub's (rows the
    /// rewrap has not moved). [`SecretError::Sealed`] when the field lives
    /// under the SK and the keys are not loaded.
    async fn get_system(&self, r: &SystemSecretRef) -> Result<SecretValue, SecretError> {
        match self.latest_row(r).await? {
            Some(row) => {
                let keys = self.loaded().ok_or(SecretError::Sealed)?;
                let mut plain = feed::open_system(&keys.skek(), &row)?;
                Ok(SecretValue::new(std::mem::take(&mut *plain)))
            }
            None => self.stub.get_system(r).await,
        }
    }

    async fn delete_system(
        &self,
        db: &mut SqliteConnection,
        owner_kind: OwnerKind,
        owner_id: &str,
    ) -> Result<(), SecretError> {
        system::delete_owner(db, owner_kind.as_str(), owner_id)
            .await
            .map_err(db_err)?;
        self.stub.delete_system(db, owner_kind, owner_id).await
    }

    async fn has_system(&self, r: &SystemSecretRef) -> Result<bool, SecretError> {
        if self.latest_row(r).await?.is_some() {
            return if self.loaded().is_some() {
                Ok(true)
            } else {
                Err(SecretError::Sealed)
            };
        }
        self.stub.has_system(r).await
    }

    /// Delivery arrives in M3b; until then this is `NotSetUp`.
    async fn render_env(&self, _target: &EnvTargetRef) -> Result<RenderReceipt, SecretError> {
        Err(SecretError::NotSetUp)
    }

    /// Delivery arrives in M3b; until then this is `NotSetUp`.
    async fn mark_applied(
        &self,
        _target: &EnvTargetRef,
        _gen: u64,
        _by: &str,
    ) -> Result<(), SecretError> {
        Err(SecretError::NotSetUp)
    }

    /// Delivery arrives in M3b; until then this is `NotSetUp`.
    async fn env_state(&self, _target: &EnvTargetRef) -> Result<EnvTargetState, SecretError> {
        Err(SecretError::NotSetUp)
    }

    fn subscribe(&self) -> broadcast::Receiver<VaultEvent> {
        self.events.subscribe()
    }
}
