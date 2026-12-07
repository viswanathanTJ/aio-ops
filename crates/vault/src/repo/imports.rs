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
