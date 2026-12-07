// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! [`LocalSealedStore`]: system secrets sealed under the local key in the
//! `sealed_secrets` table. Project secrets and env rendering are not set up.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use aio_ops_audit::{LocalKey, open_with, seal_with};
use aio_ops_db::sqlx::{SqliteConnection, SqlitePool};
use tokio::sync::broadcast;

use crate::{
    EnvTargetRef, EnvTargetState, OwnerKind, RenderReceipt, SecretError, SecretStore, SecretValue,
    SystemSecretRef, VaultEvent, VaultState,
};

const LABEL: &str = "secret-store-stub/v1";
const FORMAT: &str = "stub/v1";
/// Versions kept per (owner_kind, owner_id, field).
const KEEP_VERSIONS: i64 = 5;

/// The stub every lane uses until M3a installs VaultStore. Production-grade for system secrets.
pub struct LocalSealedStore {
    key: Arc<LocalKey>,
    pool: SqlitePool,
    // Held so subscribers' receivers stay open; the stub never sends.
    events: broadcast::Sender<VaultEvent>,
}

impl LocalSealedStore {
    #[must_use]
    pub fn new(key: Arc<LocalKey>, pool: SqlitePool) -> Self {
        let (events, _) = broadcast::channel(1);
        Self { key, pool, events }
    }
}

/// One `(owner_kind, owner_id, field)` group of stub rows, as stored. A NULL
/// column reads as an empty string, which [`StubGroup::to_ref`] refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubGroup {
    pub owner_kind: String,
    pub owner_id: String,
    pub field: String,
}

impl StubGroup {
    /// The group as a reference, or `None` when its owner kind is unknown or a
    /// column was NULL.
    #[must_use]
    pub fn to_ref(&self) -> Option<SystemSecretRef> {
        if self.owner_id.is_empty() || self.field.is_empty() {
            return None;
        }
        Some(SystemSecretRef {
            owner_kind: self.owner_kind.parse::<OwnerKind>().ok()?,
            owner_id: self.owner_id.clone(),
            field: self.field.clone(),
        })
    }
}

/// One opened stub version. The value stays inside [`SecretValue`].
#[derive(Debug)]
pub struct StubVersion {
    pub version: u32,
    pub value: SecretValue,
    pub created_at: i64,
    pub created_by: String,
}

fn version_u32(v: i64) -> Result<u32, SecretError> {
    u32::try_from(v).map_err(|_| SecretError::Db("version out of range".to_owned()))
}

/// Stub-migration API: the Vault uses it to move stub rows under its system
/// key. Every function works on the caller's connection, so the move, the
/// delete and the audit row share one `BEGIN IMMEDIATE` transaction.
impl LocalSealedStore {
    /// Every group that has at least one stub row, ordered by owner kind, owner
    /// id and field.
    ///
    /// # Errors
    /// [`SecretError::Db`].
    pub async fn stub_groups(db: &mut SqliteConnection) -> Result<Vec<StubGroup>, SecretError> {
        let rows = sqlx::query!(
            "SELECT DISTINCT owner_kind, owner_id, field FROM sealed_secrets
             ORDER BY owner_kind, owner_id, field"
        )
        .fetch_all(&mut *db)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| StubGroup {
                owner_kind: r.owner_kind.unwrap_or_default(),
                owner_id: r.owner_id.unwrap_or_default(),
                field: r.field.unwrap_or_default(),
            })
            .collect())
    }

    /// Opens every stored version of `r`, oldest first, with the stub's own
    /// label and associated data.
    ///
    /// # Errors
    /// [`SecretError::Crypto`] when a row does not open; [`SecretError::Db`].
    pub async fn stub_versions(
        &self,
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
    ) -> Result<Vec<StubVersion>, SecretError> {
        let kind = r.owner_kind.as_str();
        let rows = sqlx::query!(
            r#"SELECT version AS "version!: i64", sealed, created_at, created_by
               FROM sealed_secrets
               WHERE owner_kind = ? AND owner_id = ? AND field = ?
               ORDER BY version ASC"#,
            kind,
            r.owner_id,
            r.field,
        )
        .fetch_all(&mut *db)
        .await
        .map_err(db_err)?;
        rows.into_iter()
            .map(|row| {
                let plain = open_with(&self.key, LABEL, &aad(r, row.version), &row.sealed)
                    .map_err(|_| SecretError::Crypto)?;
                Ok(StubVersion {
                    version: version_u32(row.version)?,
                    value: SecretValue::new(plain.to_vec()),
                    created_at: row.created_at,
                    created_by: row.created_by,
                })
            })
            .collect()
    }

    /// The highest stub version of `r`, if any.
    ///
    /// # Errors
    /// [`SecretError::Db`].
    pub async fn stub_max_version(
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
    ) -> Result<Option<u32>, SecretError> {
        let kind = r.owner_kind.as_str();
        let max = sqlx::query_scalar!(
            r#"SELECT MAX(version) AS "v: i64" FROM sealed_secrets
               WHERE owner_kind = ? AND owner_id = ? AND field = ?"#,
            kind,
            r.owner_id,
            r.field,
        )
        .fetch_one(&mut *db)
        .await
        .map_err(db_err)?;
        max.map(version_u32).transpose()
    }

    /// Deletes every stub version of `r` and returns the number of rows.
    ///
    /// # Errors
    /// [`SecretError::Db`].
    pub async fn delete_stub_group(
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
    ) -> Result<u64, SecretError> {
        let kind = r.owner_kind.as_str();
        let done = sqlx::query!(
            "DELETE FROM sealed_secrets WHERE owner_kind = ? AND owner_id = ? AND field = ?",
            kind,
            r.owner_id,
            r.field,
        )
        .execute(&mut *db)
        .await
        .map_err(db_err)?;
        Ok(done.rows_affected())
    }
}

fn aad(r: &SystemSecretRef, version: i64) -> Vec<u8> {
    format!(
        "sys|{}|{}|{}|{version}",
        r.owner_kind.as_str(),
        r.owner_id,
        r.field
    )
    .into_bytes()
}

fn db_err(e: aio_ops_db::sqlx::Error) -> SecretError {
    SecretError::Db(e.to_string())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[async_trait::async_trait]
impl SecretStore for LocalSealedStore {
    fn state(&self) -> VaultState {
        VaultState::NotSetUp
    }

    fn system_available(&self) -> bool {
        true
    }

    async fn put_system(
        &self,
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
        v: SecretValue,
        created_by: &str,
    ) -> Result<u32, SecretError> {
        let kind = r.owner_kind.as_str();
        let latest = sqlx::query_scalar!(
            r#"SELECT MAX(version) AS "v: i64" FROM sealed_secrets
               WHERE owner_kind = ? AND owner_id = ? AND field = ?"#,
            kind,
            r.owner_id,
            r.field,
        )
        .fetch_one(&mut *db)
        .await
        .map_err(db_err)?;
        let version = latest.unwrap_or(0) + 1;
        let sealed = seal_with(&self.key, LABEL, &aad(r, version), v.expose());
        let created_at = now();
        sqlx::query!(
            "INSERT INTO sealed_secrets
                 (owner_kind, owner_id, field, version, sealed, format, created_at, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            kind,
            r.owner_id,
            r.field,
            version,
            sealed,
            FORMAT,
            created_at,
            created_by,
        )
        .execute(&mut *db)
        .await
        .map_err(db_err)?;
        let oldest_kept = version - KEEP_VERSIONS + 1;
        sqlx::query!(
            "DELETE FROM sealed_secrets
             WHERE owner_kind = ? AND owner_id = ? AND field = ? AND version < ?",
            kind,
            r.owner_id,
            r.field,
            oldest_kept,
        )
        .execute(&mut *db)
        .await
        .map_err(db_err)?;
        u32::try_from(version).map_err(|_| SecretError::Db("version out of range".to_owned()))
    }

    async fn get_system(&self, r: &SystemSecretRef) -> Result<SecretValue, SecretError> {
        let kind = r.owner_kind.as_str();
        let row = sqlx::query!(
            r#"SELECT version AS "version!: i64", sealed FROM sealed_secrets
               WHERE owner_kind = ? AND owner_id = ? AND field = ?
               ORDER BY version DESC LIMIT 1"#,
            kind,
            r.owner_id,
            r.field,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or(SecretError::NotFound)?;
        let plain = open_with(&self.key, LABEL, &aad(r, row.version), &row.sealed)
            .map_err(|_| SecretError::Crypto)?;
        Ok(SecretValue::new(plain.to_vec()))
    }

    async fn delete_system(
        &self,
        db: &mut SqliteConnection,
        owner_kind: OwnerKind,
        owner_id: &str,
    ) -> Result<(), SecretError> {
        let kind = owner_kind.as_str();
        sqlx::query!(
            "DELETE FROM sealed_secrets WHERE owner_kind = ? AND owner_id = ?",
            kind,
            owner_id,
        )
        .execute(&mut *db)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn has_system(&self, r: &SystemSecretRef) -> Result<bool, SecretError> {
        let kind = r.owner_kind.as_str();
        let found = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM sealed_secrets
                   WHERE owner_kind = ? AND owner_id = ? AND field = ?
               ) AS "found!: bool""#,
            kind,
            r.owner_id,
            r.field,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(found)
    }

    async fn render_env(&self, _target: &EnvTargetRef) -> Result<RenderReceipt, SecretError> {
        Err(SecretError::NotSetUp)
    }

    async fn mark_applied(
        &self,
        _target: &EnvTargetRef,
        _gen: u64,
        _by: &str,
    ) -> Result<(), SecretError> {
        Err(SecretError::NotSetUp)
    }

    async fn env_state(&self, _target: &EnvTargetRef) -> Result<EnvTargetState, SecretError> {
        Err(SecretError::NotSetUp)
    }

    fn subscribe(&self) -> broadcast::Receiver<VaultEvent> {
        self.events.subscribe()
    }
}
