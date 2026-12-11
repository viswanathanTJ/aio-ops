use sqlx::SqliteConnection;

use crate::{Provider, Result};

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DestinationRow {
    pub id: String,
    pub provider: Provider,
    pub label: String,
    pub account_hint: Option<String>,
    /// Non-secret config, JSON text.
    pub config: String,
    /// Names of the fields held in the secret store, JSON text.
    pub secret_fields: String,
    pub is_default_local: bool,
    pub auth_state: String,
    pub auth_error: Option<String>,
    pub created_by: String,
    pub created_at: i64,
}

const COLS: &str = "id, provider, label, account_hint, config, secret_fields, \
    is_default_local, auth_state, auth_error, created_by, created_at";

pub async fn insert(db: &mut SqliteConnection, d: &DestinationRow) -> Result<()> {
    sqlx::query(
        "INSERT INTO backup_destinations (id, provider, label, account_hint, config, \
         secret_fields, is_default_local, auth_state, auth_error, created_by, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&d.id)
    .bind(d.provider)
    .bind(&d.label)
    .bind(&d.account_hint)
    .bind(&d.config)
    .bind(&d.secret_fields)
    .bind(d.is_default_local)
    .bind(&d.auth_state)
    .bind(&d.auth_error)
    .bind(&d.created_by)
    .bind(d.created_at)
    .execute(db)
    .await?;
    Ok(())
}

/// Updates the mutable columns (not id, provider, default flag or creator).
/// Returns whether a row matched.
pub async fn update(db: &mut SqliteConnection, d: &DestinationRow) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE backup_destinations SET label = ?, account_hint = ?, config = ?, \
         secret_fields = ?, auth_state = ?, auth_error = ? WHERE id = ?",
    )
    .bind(&d.label)
    .bind(&d.account_hint)
    .bind(&d.config)
    .bind(&d.secret_fields)
    .bind(&d.auth_state)
    .bind(&d.auth_error)
    .bind(&d.id)
    .execute(db)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Deletes a destination (its repo row, plan links and cached snapshots go
/// with it). Returns whether a row was deleted. The caller refuses the
/// default local destination (409 `local_required`).
pub async fn delete(db: &mut SqliteConnection, id: &str) -> Result<bool> {
    let n = sqlx::query("DELETE FROM backup_destinations WHERE id = ?")
        .bind(id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(n > 0)
}

pub async fn get(db: &mut SqliteConnection, id: &str) -> Result<Option<DestinationRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_destinations WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// Default local first, then oldest first.
pub async fn list(db: &mut SqliteConnection) -> Result<Vec<DestinationRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_destinations ORDER BY is_default_local DESC, created_at, id"
    )))
    .fetch_all(db)
    .await?)
}

/// The destination marked `is_default_local`, if the first-destination
/// transaction has created it yet.
pub async fn default_local(db: &mut SqliteConnection) -> Result<Option<DestinationRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_destinations WHERE is_default_local = 1"
    )))
    .fetch_optional(db)
    .await?)
}

/// Moves a destination to `auth_state = 'expired'` with `error`. Returns
/// whether it changed, so the caller reports each expiry once.
pub async fn mark_auth_expired(db: &mut SqliteConnection, id: &str, error: &str) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE backup_destinations SET auth_state = 'expired', auth_error = ? \
         WHERE id = ? AND auth_state != 'expired'",
    )
    .bind(error)
    .bind(id)
    .execute(db)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Clears an `expired` or `error` auth state after the destination worked.
/// Returns whether it changed.
pub async fn mark_auth_ok(db: &mut SqliteConnection, id: &str) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE backup_destinations SET auth_state = 'ok', auth_error = NULL \
         WHERE id = ? AND auth_state != 'ok'",
    )
    .bind(id)
    .execute(db)
    .await?
    .rows_affected();
    Ok(n > 0)
}
