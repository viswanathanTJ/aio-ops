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
