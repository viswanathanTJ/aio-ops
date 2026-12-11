use sqlx::SqliteConnection;

use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SnapshotRow {
    pub id: String,
    pub destination_id: String,
    /// 64 hex characters.
    pub restic_id: String,
    pub plan_id: Option<String>,
    pub run_id: Option<String>,
    pub time: i64,
    /// JSON text.
    pub paths: String,
    /// JSON text.
    pub tags: String,
    pub bytes_total: Option<i64>,
    pub bytes_new: Option<i64>,
    pub files: Option<i64>,
    /// Files the engine could not read.
    pub error_count: i64,
    pub pinned: bool,
    pub keep_until: Option<i64>,
    pub forgotten_at: Option<i64>,
}

const COLS: &str = "id, destination_id, restic_id, plan_id, run_id, time, paths, tags, \
    bytes_total, bytes_new, files, error_count, pinned, keep_until, forgotten_at";

/// Inserts snapshots, or refreshes the existing row for the same
/// `(destination_id, restic_id)`: its id, `pinned` and `keep_until` stay, and
/// plan/run links are only replaced by a non-null value.
pub async fn upsert_many(db: &mut SqliteConnection, rows: &[SnapshotRow]) -> Result<()> {
    for r in rows {
        sqlx::query(
            "INSERT INTO backup_snapshots (id, destination_id, restic_id, plan_id, run_id, time, \
             paths, tags, bytes_total, bytes_new, files, error_count, pinned, keep_until, forgotten_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (destination_id, restic_id) DO UPDATE SET \
             plan_id = COALESCE(excluded.plan_id, plan_id), \
             run_id = COALESCE(excluded.run_id, run_id), \
             time = excluded.time, paths = excluded.paths, tags = excluded.tags, \
             bytes_total = excluded.bytes_total, bytes_new = excluded.bytes_new, \
             files = excluded.files, error_count = excluded.error_count, \
             forgotten_at = excluded.forgotten_at",
        )
        .bind(&r.id)
        .bind(&r.destination_id)
        .bind(&r.restic_id)
        .bind(&r.plan_id)
        .bind(&r.run_id)
        .bind(r.time)
        .bind(&r.paths)
        .bind(&r.tags)
        .bind(r.bytes_total)
        .bind(r.bytes_new)
        .bind(r.files)
        .bind(r.error_count)
        .bind(r.pinned)
        .bind(r.keep_until)
        .bind(r.forgotten_at)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

/// Every cached snapshot that is not forgotten, newest first.
pub async fn list(db: &mut SqliteConnection) -> Result<Vec<SnapshotRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_snapshots WHERE forgotten_at IS NULL ORDER BY time DESC, id"
    )))
    .fetch_all(db)
    .await?)
}

/// Snapshots of a plan that are not forgotten, newest first.
pub async fn list_for_plan(db: &mut SqliteConnection, plan_id: &str) -> Result<Vec<SnapshotRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_snapshots WHERE plan_id = ? AND forgotten_at IS NULL \
         ORDER BY time DESC, id"
    )))
    .bind(plan_id)
    .fetch_all(db)
    .await?)
}

/// Marks the destination's cached snapshots with these restic ids as
/// forgotten at `now` (ids not in the cache are ignored). Returns the rows
/// changed.
pub async fn mark_forgotten(
    db: &mut SqliteConnection,
    destination_id: &str,
    restic_ids: &[String],
    now: i64,
) -> Result<u64> {
    let mut n = 0;
    for id in restic_ids {
        n += sqlx::query(
            "UPDATE backup_snapshots SET forgotten_at = ? \
             WHERE destination_id = ? AND restic_id = ? AND forgotten_at IS NULL",
        )
        .bind(now)
        .bind(destination_id)
        .bind(id)
        .execute(&mut *db)
        .await?
        .rows_affected();
    }
    Ok(n)
}
