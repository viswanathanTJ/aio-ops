//! `vault_system_secrets`: server-side credentials wrapped under the SK.

use aio_ops_db::sqlx::{self, SqliteConnection};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysRow {
    pub id: String,
    pub owner_kind: String,
    pub owner_id: String,
    pub field: String,
    pub version: i64,
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub sk_id: String,
    pub created_at: i64,
    pub created_by: String,
    pub superseded_at: Option<i64>,
}

/// Appends a version and marks the previous live one superseded at the new
/// row's `created_at`. The caller must hold `BEGIN IMMEDIATE`: the supersede
/// UPDATE and the INSERT are not atomic on their own.
pub async fn insert(db: &mut SqliteConnection, r: &SysRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE vault_system_secrets SET superseded_at = ? \
         WHERE owner_kind = ? AND owner_id = ? AND field = ? AND superseded_at IS NULL",
        r.created_at,
        r.owner_kind,
        r.owner_id,
        r.field
    )
    .execute(&mut *db)
    .await?;
    sqlx::query!(
        "INSERT INTO vault_system_secrets \
         (id, owner_kind, owner_id, field, version, ciphertext, wrapped_dek, sk_id, \
          created_at, created_by, superseded_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        r.id,
        r.owner_kind,
        r.owner_id,
        r.field,
        r.version,
        r.ciphertext,
        r.wrapped_dek,
        r.sk_id,
        r.created_at,
        r.created_by,
        r.superseded_at
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn latest(
    db: &mut SqliteConnection,
    owner_kind: &str,
    owner_id: &str,
    field: &str,
) -> Result<Option<SysRow>, sqlx::Error> {
    sqlx::query_as!(
        SysRow,
        "SELECT id AS \"id!\", owner_kind, owner_id, field, version, ciphertext, wrapped_dek, \
                sk_id, created_at, created_by, superseded_at \
         FROM vault_system_secrets WHERE owner_kind = ? AND owner_id = ? AND field = ? \
         ORDER BY version DESC LIMIT 1",
        owner_kind,
        owner_id,
        field
    )
    .fetch_optional(db)
    .await
}

pub async fn delete_owner(
    db: &mut SqliteConnection,
    owner_kind: &str,
    owner_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "DELETE FROM vault_system_secrets WHERE owner_kind = ? AND owner_id = ?",
        owner_kind,
        owner_id
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Keeps the newest `keep` versions of the field and deletes the rest.
pub async fn prune_keep(
    db: &mut SqliteConnection,
    owner_kind: &str,
    owner_id: &str,
    field: &str,
    keep: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "DELETE FROM vault_system_secrets \
         WHERE owner_kind = ? AND owner_id = ? AND field = ? AND version NOT IN ( \
             SELECT version FROM vault_system_secrets \
             WHERE owner_kind = ? AND owner_id = ? AND field = ? \
             ORDER BY version DESC LIMIT ?)",
        owner_kind,
        owner_id,
        field,
        owner_kind,
        owner_id,
        field,
        keep
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Inserts `r` exactly as given: no other row is marked superseded. Used by
/// the stub rewrap, which writes older versions with their own
/// `superseded_at`.
pub async fn insert_as_is(db: &mut SqliteConnection, r: &SysRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "INSERT INTO vault_system_secrets \
         (id, owner_kind, owner_id, field, version, ciphertext, wrapped_dek, sk_id, \
          created_at, created_by, superseded_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        r.id,
        r.owner_kind,
        r.owner_id,
        r.field,
        r.version,
        r.ciphertext,
        r.wrapped_dek,
        r.sk_id,
        r.created_at,
        r.created_by,
        r.superseded_at
    )
    .execute(db)
    .await?;
    Ok(())
}

/// `(version, created_at)` of every stored version of the field, oldest first.
pub async fn versions(
    db: &mut SqliteConnection,
    owner_kind: &str,
    owner_id: &str,
    field: &str,
) -> Result<Vec<(i64, i64)>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT version, created_at FROM vault_system_secrets \
         WHERE owner_kind = ? AND owner_id = ? AND field = ? ORDER BY version ASC",
        owner_kind,
        owner_id,
        field
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.version, r.created_at))
        .collect())
}

/// The newest version of every field, newest `created_at` first.
pub async fn latest_all(db: &mut SqliteConnection) -> Result<Vec<SysRow>, sqlx::Error> {
    sqlx::query_as!(
        SysRow,
        "SELECT s.id AS \"id!\", s.owner_kind, s.owner_id, s.field, s.version, s.ciphertext, \
                s.wrapped_dek, s.sk_id, s.created_at, s.created_by, s.superseded_at \
         FROM vault_system_secrets s \
         WHERE s.version = ( \
             SELECT MAX(t.version) FROM vault_system_secrets t \
             WHERE t.owner_kind = s.owner_kind AND t.owner_id = s.owner_id AND t.field = s.field) \
         ORDER BY s.created_at DESC, s.id DESC"
    )
    .fetch_all(db)
    .await
}
