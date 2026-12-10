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

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use aio_ops_audit::{Actor, Audit, AuditEntry, AuditResult, LocalKey};
use aio_ops_core::Clock;
use aio_ops_db::sqlx::{self, Connection as _, SqliteConnection, SqlitePool};
use aio_ops_redact::{KnownValues, Zeroizing};
use aio_ops_secrets::{
    EnvTargetRef, EnvTargetState, LocalSealedStore, OwnerKind, RenderReceipt, SecretError,
    SecretStore, SecretValue, SystemSecretRef, VaultEvent, VaultState,
};
use serde_json::json;
use tokio::sync::broadcast;

use crate::aad;
use crate::crypto::{Envelope, Key32, envelope_open, envelope_seal};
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
/// Sealed reason from [`VaultStore::effective_state`]: a keyring exists but
/// [`VaultStore::start`] has not finished yet.
pub const REASON_STARTING: &str = "starting";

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
    /// Stub groups left in the stub by this start: a transaction failed (the
    /// next start retries) or the owner cannot be bound under the SK.
    pub failed: u32,
    /// Why the Vault is sealed (one of the `REASON_*` constants), else `None`.
    pub reason: Option<&'static str>,
}

struct Inner {
    state: VaultState,
    keys: Option<Arc<Keys>>,
    reason: Option<&'static str>,
    /// Set once the keyring step has decided the state.
    started: bool,
}

type Hook = Arc<dyn Fn(VaultEvent) + Send + Sync>;

/// The redaction feed's state, shared with the tasks that rebuild the
/// matcher (ruling C41).
///
/// Every change of `fed` and the matcher rebuild that follows it happen
/// under `rebuild`, an async mutex whose owned guard travels into the
/// blocking build, so rebuilds run one at a time and in order: no update is
/// lost and the async worker never runs the build. `fed` (a sync mutex) is
/// held only to read or swap the list, never across the build.
struct Feed {
    known: &'static KnownValues,
    /// The last values fed to `known`, newest first, so new values can be
    /// added without decrypting everything again.
    fed: Mutex<Vec<Zeroizing<String>>>,
    rebuild: Arc<tokio::sync::Mutex<()>>,
    /// Matcher rebuilds so far (a read-only count for tests and diagnostics).
    rebuilds: AtomicU64,
}

impl Feed {
    fn new(known: &'static KnownValues) -> Arc<Self> {
        Arc::new(Self {
            known,
            fed: Mutex::new(Vec::new()),
            rebuild: Arc::new(tokio::sync::Mutex::new(())),
            rebuilds: AtomicU64::new(0),
        })
    }

    fn fed(&self) -> std::sync::MutexGuard<'_, Vec<Zeroizing<String>>> {
        // Replaced whole under the lock, so a poisoned lock is safe to recover.
        self.fed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Rebuilds the matcher from `values` on the blocking pool, still
    /// holding `guard`, and remembers them as `fed` once the build is done
    /// (a build that panics leaves `fed` matching the matcher it left).
    /// Returns once the matcher masks them. If the caller is cancelled while
    /// waiting, the build and the `fed` update still finish before the
    /// guard is released, so the next rebuild sees both.
    async fn install(
        self: &Arc<Self>,
        guard: tokio::sync::OwnedMutexGuard<()>,
        values: Vec<Zeroizing<String>>,
    ) {
        let feed = self.clone();
        self.rebuilds.fetch_add(1, Ordering::Relaxed);
        let built = tokio::task::spawn_blocking(move || {
            let _serialised = guard;
            let copy = values.clone();
            feed.known.replace_source(feed::SOURCE, values);
            *feed.fed() = copy;
        })
        .await;
        if let Err(e) = built {
            tracing::warn!(error = %e, "vault redaction matcher rebuild failed");
        }
    }
}

/// The real secret store. Build it with [`VaultStore::new`] (no I/O), install
/// it, then call [`VaultStore::start`].
pub struct VaultStore {
    pool: SqlitePool,
    audit: Arc<Audit>,
    clock: Arc<dyn Clock>,
    stub: LocalSealedStore,
    inner: RwLock<Inner>,
    events: broadcast::Sender<VaultEvent>,
    hook: RwLock<Option<Hook>>,
    feed: Arc<Feed>,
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
) -> Result<Envelope, SecretError> {
    let dek_aad = aad::dek(id, keys.sk_id()).map_err(|_| SecretError::Crypto)?;
    let value_aad = aad::sys(r.owner_kind.as_str(), &r.owner_id, &r.field, version)
        .map_err(|_| SecretError::Crypto)?;
    Ok(envelope_seal(&keys.skek(), &dek_aad, &value_aad, plain))
}

/// Opens a `vault_system_secrets` row under the SKEK (the inverse of
/// [`seal_system`]).
pub(crate) fn open_system(skek: &Key32, row: &SysRow) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let version = u32::try_from(row.version).map_err(|_| SecretError::Crypto)?;
    let dek_aad = aad::dek(&row.id, &row.sk_id).map_err(|_| SecretError::Crypto)?;
    let value_aad = aad::sys(&row.owner_kind, &row.owner_id, &row.field, version)
        .map_err(|_| SecretError::Crypto)?;
    let env = Envelope {
        ciphertext: row.ciphertext.clone(),
        wrapped_dek: row.wrapped_dek.clone(),
    };
    envelope_open(skek, &dek_aad, &value_aad, &env).map_err(|_| SecretError::Crypto)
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
            inner: RwLock::new(Inner {
                state: VaultState::NotSetUp,
                keys: None,
                reason: None,
                started: false,
            }),
            events,
            hook: RwLock::new(None),
            feed: Feed::new(KnownValues::global()),
        }
    }

    /// Feeds redaction into `known` instead of the process-wide set.
    #[must_use]
    pub fn with_known(mut self, known: &'static KnownValues) -> Self {
        self.feed = Feed::new(known);
        self
    }

    /// How many times this store has rebuilt the redaction matcher (a
    /// read-only count, for tests and diagnostics).
    #[must_use]
    pub fn feed_rebuilds(&self) -> u64 {
        self.feed.rebuilds.load(Ordering::Relaxed)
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
            started: true,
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

    /// After the first recovery kit is committed (`vault_meta.state = 'ready'`):
    /// `NeedsRecoveryKit` with keys loaded becomes `Unlocked`, keeping the same
    /// keys. Any other state is left alone. No event is sent: `start` already
    /// sent `Unlocked` for `NeedsRecoveryKit`. Returns whether the state moved.
    pub fn mark_ready(&self) -> bool {
        let mut inner = self.write();
        if inner.state != VaultState::NeedsRecoveryKit || inner.keys.is_none() {
            return false;
        }
        inner.state = VaultState::Unlocked;
        inner.reason = None;
        true
    }

    /// Why the Vault is sealed (a `REASON_*` constant), else `None`.
    #[must_use]
    pub fn sealed_reason(&self) -> Option<&'static str> {
        self.read().reason
    }

    /// The state other modules should act on. Before [`VaultStore::start`]
    /// has decided the state, a keyring in the database (a meta row, or
    /// keyring or value rows) means `Sealed` (reason [`REASON_STARTING`]),
    /// else `NotSetUp`; afterwards it equals
    /// [`SecretStore::state`].
    ///
    /// # Errors
    /// [`SecretError::Db`] while not started.
    pub async fn effective_state(&self) -> Result<VaultState, SecretError> {
        Ok(self.effective().await?.0)
    }

    /// The sealed reason matching [`VaultStore::effective_state`].
    ///
    /// # Errors
    /// [`SecretError::Db`] while not started.
    pub async fn effective_sealed_reason(&self) -> Result<Option<&'static str>, SecretError> {
        Ok(self.effective().await?.1)
    }

    async fn effective(&self) -> Result<(VaultState, Option<&'static str>), SecretError> {
        {
            let inner = self.read();
            if inner.started {
                return Ok((inner.state, inner.reason));
            }
        }
        let mut c = self.pool.acquire().await.map_err(db_err)?;
        let has_keyring = meta::get(&mut c).await.map_err(db_err)?.is_some()
            || meta::has_vault_rows(&mut c).await.map_err(db_err)?;
        drop(c);
        // `start` may have finished meanwhile.
        let inner = self.read();
        if inner.started {
            return Ok((inner.state, inner.reason));
        }
        Ok(if has_keyring {
            (VaultState::Sealed, Some(REASON_STARTING))
        } else {
            (VaultState::NotSetUp, None)
        })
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
            match self.rewrap().await {
                Ok((moved, failed)) => {
                    report.migrated = moved;
                    report.failed = failed;
                }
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
    /// - no meta row but keyring or value rows left: `Sealed`
    ///   (`keyring_damaged`), with or without a key; nothing is written
    ///   (ruling C43);
    /// - no unlock key: `Sealed` (`no_unlock_key`) when a keyring exists, else
    ///   `NotSetUp`;
    /// - no keyring and no value rows: creates it and appends
    ///   `vault.initialized` in one `BEGIN IMMEDIATE` transaction →
    ///   `NeedsRecoveryKit`;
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
            let damaged = !has_keyring && meta::has_vault_rows(&mut c).await.map_err(db_err)?;
            drop(c);
            return Ok(if damaged {
                tracing::warn!("the vault keyring is damaged (no meta row); sealed");
                self.sealed(REASON_KEYRING_DAMAGED)
            } else if has_keyring {
                self.sealed(REASON_NO_UNLOCK_KEY)
            } else {
                self.set(VaultState::NotSetUp, None, None);
                StartReport {
                    state: VaultState::NotSetUp,
                    initialized: false,
                    migrated: 0,
                    failed: 0,
                    reason: None,
                }
            });
        };
        // Read only first (deferred transaction: one snapshot of meta and slots).
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let existing = meta::get(&mut tx).await.map_err(db_err)?;
        let (keys, initialized, ready) = match existing {
            Some(row) => {
                let loaded = keyring::load(&mut tx, &uk).await;
                let _ = tx.rollback().await;
                match self.loaded_outcome(loaded, row.state)? {
                    Ok(k) => k,
                    Err(report) => return Ok(report),
                }
            }
            None => {
                let damaged = meta::has_vault_rows(&mut tx).await.map_err(db_err)?;
                let _ = tx.rollback().await;
                if damaged {
                    tracing::warn!("the vault keyring is damaged (no meta row); sealed");
                    return Ok(self.sealed(REASON_KEYRING_DAMAGED));
                }
                match self.init_keyring(&uk).await? {
                    Ok(k) => k,
                    Err(report) => return Ok(report),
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
            failed: 0,
            reason: None,
        })
    }

    /// Creates the keyring and appends `vault.initialized` in one
    /// `BEGIN IMMEDIATE` transaction. If another start created it meanwhile,
    /// loads it instead.
    async fn init_keyring(
        &self,
        uk: &Key32,
    ) -> Result<Result<(Keys, bool, bool), StartReport>, SecretError> {
        let now = self.now();
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_err)?;
        if let Some(row) = meta::get(&mut tx).await.map_err(db_err)? {
            let loaded = keyring::load(&mut tx, uk).await;
            let _ = tx.rollback().await;
            return self.loaded_outcome(loaded, row.state);
        }
        let keys = match keyring::init(&mut tx, uk, now, SYSTEM_BY).await {
            Ok(k) => k,
            Err(KeyringError::Corrupt) => {
                let _ = tx.rollback().await;
                tracing::warn!("the vault keyring is damaged (no meta row); sealed");
                return Ok(Err(self.sealed(REASON_KEYRING_DAMAGED)));
            }
            Err(e) => return Err(SecretError::Db(e.to_string())),
        };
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
        Ok(Ok((keys, true, false)))
    }

    /// Maps a keyring load to `(keys, initialized, ready)` or a sealed report.
    fn loaded_outcome(
        &self,
        loaded: Result<Option<Keys>, KeyringError>,
        meta_state: MetaState,
    ) -> Result<Result<(Keys, bool, bool), StartReport>, SecretError> {
        match loaded {
            Ok(Some(keys)) => Ok(Ok((keys, false, meta_state == MetaState::Ready))),
            Err(KeyringError::WrongUnlockKey) => {
                tracing::warn!("the unlock key does not open this vault; sealed");
                Ok(Err(self.sealed(REASON_WRONG_UNLOCK_KEY)))
            }
            Err(KeyringError::Db(e)) => Err(db_err(e)),
            Ok(None) | Err(_) => {
                tracing::warn!("the vault keyring is damaged; sealed");
                Ok(Err(self.sealed(REASON_KEYRING_DAMAGED)))
            }
        }
    }

    fn sealed(&self, reason: &'static str) -> StartReport {
        self.set(VaultState::Sealed, None, Some(reason));
        StartReport {
            state: VaultState::Sealed,
            initialized: false,
            migrated: 0,
            failed: 0,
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
        Ok(self.rewrap().await?.0)
    }

    /// [`VaultStore::rewrap_stub`] returning `(moved, left in the stub)`.
    async fn rewrap(&self) -> Result<(u32, u32), SecretError> {
        let keys = self.keys()?;
        // One connection with secure_delete on (ruling C42), so the stub
        // rows each group deletes are zeroed rather than left in free pages.
        let mut conn = crate::db::secure_conn(&self.pool).await.map_err(db_err)?;
        let groups = LocalSealedStore::stub_groups(&mut conn).await?;
        let (mut moved, mut failed) = (0, 0);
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
                failed += 1;
                continue;
            };
            match self.rewrap_group(&mut conn, &keys, &r).await {
                Ok(true) => moved += 1,
                Ok(false) => {}
                Err(e) => {
                    failed += 1;
                    tracing::warn!(
                        owner_kind = r.owner_kind.as_str(),
                        owner_id = %r.owner_id,
                        field = %r.field,
                        error = %e,
                        "stub secret not migrated; the next run retries"
                    );
                }
            }
        }
        // Best effort: the WAL still holds the deleted rows' old pages.
        conn.finish().await;
        Ok((moved, failed))
    }

    async fn rewrap_group(
        &self,
        conn: &mut SqliteConnection,
        keys: &Keys,
        r: &SystemSecretRef,
    ) -> Result<bool, SecretError> {
        let kind = r.owner_kind.as_str();
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await.map_err(db_err)?;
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
    ///
    /// The connection is taken before the rebuild lock (a `put_system`
    /// caller may hold a connection while it waits for that lock), and the
    /// lock is held across the scan so a value fed meanwhile is added on top
    /// of the new set rather than replaced by it.
    pub async fn refresh_feed(&self) {
        let Some(keys) = self.loaded() else {
            let guard = self.feed.rebuild.clone().lock_owned().await;
            self.feed.install(guard, Vec::new()).await;
            return;
        };
        let mut c = match self.pool.acquire().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %db_err(e), "vault redaction feed not refreshed");
                return;
            }
        };
        let guard = self.feed.rebuild.clone().lock_owned().await;
        let collected = feed::collect(&mut c, &keys, &self.stub).await;
        // The scan read every value row once; give the pages it cached back
        // rather than keep them for the pool's lifetime.
        if let Err(e) = sqlx::query("PRAGMA shrink_memory").execute(&mut *c).await {
            tracing::debug!(error = %e, "sqlite shrink_memory failed");
        }
        drop(c);
        match collected {
            Ok(values) => self.feed.install(guard, values).await,
            Err(e) => tracing::warn!(error = %e, "vault redaction feed not refreshed"),
        }
    }

    /// Adds one new value to the fed set (newest first, same bounds), so it is
    /// masked once this returns, without decrypting everything again. The
    /// values API calls it after committing a secret-kind value.
    pub async fn feed_one(&self, plain: &[u8]) {
        self.feed_many([plain]).await;
    }

    /// Adds a batch of new values with one matcher rebuild (ruling C41): the
    /// import calls it once after its commit. Values the feed never takes
    /// (too short, too long, not UTF-8; a property of the caller's own value
    /// only) are skipped, and with none left nothing is rebuilt. Otherwise
    /// the call always rebuilds exactly once, whether or not the values were
    /// fed before (C46: no timing oracle). The update runs in its own task, so a request dropped
    /// while it waits for the rebuild lock still gets its values masked.
    pub async fn feed_many<'a>(&self, values: impl IntoIterator<Item = &'a [u8]>) {
        let fresh: Vec<Zeroizing<String>> = values
            .into_iter()
            .filter(|v| feed::eligible(v))
            .filter_map(|v| std::str::from_utf8(v).ok())
            .map(|s| Zeroizing::new(s.to_owned()))
            .collect();
        if fresh.is_empty() {
            return;
        }
        let feed = self.feed.clone();
        let task = tokio::spawn(async move {
            let guard = feed.rebuild.clone().lock_owned().await;
            let next = {
                let fed = feed.fed();
                // Each value once: the batch first (deduplicated, so the
                // same secret imported into several layers counts once),
                // then the earlier set without the batch's values (a value
                // fed again moves to the front). Repeats never crowd
                // distinct values out under the caps.
                //
                // Always one rebuild, even when every value was fed already
                // (ruling C46): skipping it would make the call measurably
                // faster exactly when a guess equals a secret held anywhere
                // in the Vault.
                let mut batch: Vec<&Zeroizing<String>> = Vec::with_capacity(fresh.len());
                for v in &fresh {
                    if !batch.contains(&v) {
                        batch.push(v);
                    }
                }
                let mut c = feed::Collector::default();
                for v in &batch {
                    c.push(v.as_bytes());
                }
                for v in fed.iter().filter(|v| !batch.contains(v)) {
                    c.push(v.as_bytes());
                }
                c.into_values()
            };
            drop(fresh);
            feed.install(guard, next).await;
        });
        if let Err(e) = task.await {
            tracing::warn!(error = %e, "vault redaction feed not updated");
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

    fn open_row(&self, row: &SysRow) -> Result<SecretValue, SecretError> {
        let keys = self.loaded().ok_or(SecretError::Sealed)?;
        let mut plain = open_system(&keys.skek(), row)?;
        Ok(SecretValue::new(std::mem::take(&mut *plain)))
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
            let version = self.put_vault(db, &keys, r, &v, created_by).await?;
            // Masked at once (spec §5.5), even before the caller commits.
            self.feed_one(v.expose()).await;
            return Ok(version);
        }
        if self.state() == VaultState::Sealed || meta::get(db).await.map_err(db_err)?.is_some() {
            return Err(SecretError::Sealed);
        }
        self.stub.put_system(db, r, v, created_by).await
    }

    /// The newest `vault_system_secrets` version, else the stub's (rows the
    /// rewrap has not moved). [`SecretError::Sealed`] when the field lives
    /// under the SK and the keys are not loaded.
    ///
    /// A rewrap may commit between the vault read and the stub read; the vault
    /// is then read once more. That is enough: a group moves in one
    /// transaction and the stub is never written again once keys are loaded.
    async fn get_system(&self, r: &SystemSecretRef) -> Result<SecretValue, SecretError> {
        if let Some(row) = self.latest_row(r).await? {
            return self.open_row(&row);
        }
        match self.stub.get_system(r).await {
            Err(SecretError::NotFound) => match self.latest_row(r).await? {
                Some(row) => self.open_row(&row),
                None => Err(SecretError::NotFound),
            },
            other => other,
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

    /// Same tables and the same re-read as [`SecretStore::get_system`].
    async fn has_system(&self, r: &SystemSecretRef) -> Result<bool, SecretError> {
        let in_vault = |found: bool| {
            if self.loaded().is_some() {
                Ok(found)
            } else {
                Err(SecretError::Sealed)
            }
        };
        if self.latest_row(r).await?.is_some() {
            return in_vault(true);
        }
        if self.stub.has_system(r).await? {
            return Ok(true);
        }
        if self.latest_row(r).await?.is_some() {
            return in_vault(true);
        }
        Ok(false)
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
