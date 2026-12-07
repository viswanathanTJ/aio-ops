//! `vault_keys`: key metadata (never a value).

use aio_ops_db::sqlx::{self, SqliteConnection};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    pub id: String,
    pub project_id: String,
    pub name: String,
    /// `secret` or `plain`.
    pub kind: String,
    /// `public` or `server_only`.
    pub exposure: String,
    pub revealable: bool,
    pub rotate_after_days: Option<i64>,
    pub note: Option<String>,
    pub created_at: i64,
    pub created_by: String,
    pub deleted_at: Option<i64>,
}

pub async fn insert(db: &mut SqliteConnection, k: &KeyRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "INSERT INTO vault_keys \
         (id, project_id, name, kind, exposure, revealable, rotate_after_days, note, \
          created_at, created_by, deleted_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        k.id,
        k.project_id,
        k.name,
        k.kind,
        k.exposure,
        k.revealable,
        k.rotate_after_days,
        k.note,
        k.created_at,
        k.created_by,
        k.deleted_at
    )
    .execute(db)
    .await?;
    Ok(())
}

/// The live (not deleted) key of that name.
pub async fn by_name(
    db: &mut SqliteConnection,
    project_id: &str,
    name: &str,
) -> Result<Option<KeyRow>, sqlx::Error> {
    sqlx::query_as!(
        KeyRow,
        "SELECT id AS \"id!\", project_id, name, kind, exposure, \
                revealable AS \"revealable!: bool\", rotate_after_days, note, \
                created_at, created_by, deleted_at \
         FROM vault_keys WHERE project_id = ? AND name = ? AND deleted_at IS NULL",
        project_id,
        name
    )
    .fetch_optional(db)
    .await
}

pub async fn list_for_project(
    db: &mut SqliteConnection,
    project_id: &str,
) -> Result<Vec<KeyRow>, sqlx::Error> {
    sqlx::query_as!(
        KeyRow,
        "SELECT id AS \"id!\", project_id, name, kind, exposure, \
                revealable AS \"revealable!: bool\", rotate_after_days, note, \
                created_at, created_by, deleted_at \
         FROM vault_keys WHERE project_id = ? AND deleted_at IS NULL ORDER BY name",
        project_id
    )
    .fetch_all(db)
    .await
}

/// Updates kind, exposure, revealable, rotation and note. Raises
/// `server_only_to_client` (trigger) when the flip would expose a client target.
pub async fn update(db: &mut SqliteConnection, k: &KeyRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE vault_keys SET kind = ?, exposure = ?, revealable = ?, \
                rotate_after_days = ?, note = ? WHERE id = ?",
        k.kind,
        k.exposure,
        k.revealable,
        k.rotate_after_days,
        k.note,
        k.id
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn soft_delete(db: &mut SqliteConnection, id: &str, now: i64) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE vault_keys SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL",
        now,
        id
    )
    .execute(db)
    .await?;
    Ok(())
}
