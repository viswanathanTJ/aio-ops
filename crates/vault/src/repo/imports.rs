//! `vault_imports`: the encrypted original of each `.env` import.

use aio_ops_db::sqlx::{self, SqliteConnection};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRow {
    pub id: String,
    pub project_id: String,
    pub source: String,
    /// The original text, encrypted by the caller (AAD `import|{id}`).
    pub original: Vec<u8>,
    pub key_count: i64,
    pub created_at: i64,
    pub created_by: String,
}

pub async fn insert(db: &mut SqliteConnection, r: &ImportRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "INSERT INTO vault_imports (id, project_id, source, original, key_count, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        r.id,
        r.project_id,
        r.source,
        r.original,
        r.key_count,
        r.created_at,
        r.created_by
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Deletes imports created before `cutoff`; returns `(import_id, project_slug)`
/// for each, so the caller can audit `vault.import_purged`.
pub async fn purge_older_than(
    db: &mut SqliteConnection,
    cutoff: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT i.id AS \"id!\", p.slug AS slug FROM vault_imports i \
         JOIN vault_projects p ON p.id = i.project_id \
         WHERE i.created_at < ? ORDER BY i.created_at, i.id",
        cutoff
    )
    .fetch_all(&mut *db)
    .await?;
    sqlx::query!("DELETE FROM vault_imports WHERE created_at < ?", cutoff)
        .execute(db)
        .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.slug)).collect())
}

/// An import due for the purge: what its audit row names (never the text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expired {
    pub id: String,
    pub project_slug: String,
    pub source: String,
    pub key_count: i64,
}

/// Imports created before `cutoff`, oldest first. Nothing is deleted.
pub async fn older_than(
    db: &mut SqliteConnection,
    cutoff: i64,
) -> Result<Vec<Expired>, sqlx::Error> {
    sqlx::query_as!(
        Expired,
        "SELECT i.id AS \"id!\", p.slug AS project_slug, i.source, i.key_count \
         FROM vault_imports i JOIN vault_projects p ON p.id = i.project_id \
         WHERE i.created_at < ? ORDER BY i.created_at, i.id",
        cutoff
    )
    .fetch_all(db)
    .await
}

/// Deletes import `id` if it is still older than `cutoff`; whether a row went.
pub async fn delete_older(
    db: &mut SqliteConnection,
    id: &str,
    cutoff: i64,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query!(
        "DELETE FROM vault_imports WHERE id = ? AND created_at < ?",
        id,
        cutoff
    )
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// The current version's fingerprint of every layer of the project's live
/// keys: `(key name, env slug or None for shared, fp)`. A layer whose
/// current version is a tombstone is left out (it holds no value).
pub async fn current_fps(
    db: &mut SqliteConnection,
    project_id: &str,
) -> Result<Vec<(String, Option<String>, Vec<u8>)>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT k.name AS \"name!\", e.slug AS \"env?\", v.fp AS \"fp!\" \
         FROM vault_values v \
         JOIN vault_keys k ON k.id = v.key_id \
         LEFT JOIN vault_environments e ON e.id = v.env_id \
         WHERE k.project_id = ? AND k.deleted_at IS NULL AND v.tombstone = 0 \
           AND v.version = (SELECT MAX(w.version) FROM vault_values w \
                            WHERE w.key_id = v.key_id AND w.env_id IS v.env_id)",
        project_id
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|r| (r.name, r.env, r.fp)).collect())
}

/// Which of `key_ids` are assigned to an Android or web target, in one
/// query (the ids go in as a JSON array).
pub async fn client_assigned(
    db: &mut SqliteConnection,
    key_ids: &[String],
) -> Result<std::collections::HashSet<String>, sqlx::Error> {
    if key_ids.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let ids = serde_json::to_string(key_ids).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let rows = sqlx::query_scalar!(
        "SELECT DISTINCT kt.key_id AS \"key_id!\" FROM vault_key_targets kt \
         JOIN vault_targets t ON t.id = kt.target_id \
         WHERE t.kind IN ('android', 'web') \
           AND kt.key_id IN (SELECT value FROM json_each(?))",
        ids
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().collect())
}
