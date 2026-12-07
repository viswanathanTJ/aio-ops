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

/// The message of the `server_only_to_client` triggers (migration 3101).
pub const EXPOSURE_REFUSED: &str = "server_only_to_client";

/// Whether `e` is a `server_only_to_client` trigger refusal (spec §7.2, the
/// database's second line behind the API check).
#[must_use]
pub fn is_exposure_refusal(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(|d| d.message() == EXPOSURE_REFUSED)
}

/// How many Android or web targets the key is assigned to.
pub async fn client_assignments(
    db: &mut SqliteConnection,
    key_id: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        "SELECT COUNT(*) FROM vault_key_targets kt JOIN vault_targets t ON t.id = kt.target_id \
         WHERE kt.key_id = ? AND t.kind IN ('android', 'web')",
        key_id
    )
    .fetch_one(db)
    .await
}

/// The `vault.rotation_default_days` setting (JSON number, or `null` for
/// off); `None` when it is missing or malformed.
pub async fn default_rotation_days(
    db: &mut SqliteConnection,
) -> Result<Option<Option<i64>>, sqlx::Error> {
    let raw =
        sqlx::query_scalar!("SELECT value FROM settings WHERE key = 'vault.rotation_default_days'")
            .fetch_optional(db)
            .await?;
    Ok(raw.and_then(|v| serde_json::from_str::<Option<i64>>(&v).ok()))
}

/// The `vault.reveal_alert` setting (JSON `true`/`false`): whether a reveal
/// raises the `secret.revealed` event. Missing or malformed reads as `true`,
/// so a broken setting never silences the alert.
pub async fn reveal_alert(db: &mut SqliteConnection) -> Result<bool, sqlx::Error> {
    let raw = sqlx::query_scalar!("SELECT value FROM settings WHERE key = 'vault.reveal_alert'")
        .fetch_optional(db)
        .await?;
    Ok(raw
        .and_then(|v| serde_json::from_str::<bool>(&v).ok())
        .unwrap_or(true))
}
