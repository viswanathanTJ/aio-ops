//! `metrics.db`: series registry and packed chunk tables.

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use sqlx::{
    FromRow, Sqlite, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::{
    chunk::{Agg, ChunkError, pack_aggs, pack_raw},
    key::{Kind, SeriesKey},
};

/// Hard cap on registered series.
pub const MAX_SERIES: i64 = 2000;

const MAX_CONNECTIONS: u32 = 4;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("chunk error: {0}")]
    Chunk(#[from] ChunkError),
}

#[derive(Debug, Clone, FromRow)]
pub struct SeriesRow {
    pub id: i64,
    pub key: String,
    pub kind: String,
    pub unit: String,
    pub last_seen_at: i64,
}

/// Handle to `metrics.db`. Cheap to clone (the pool is shared).
#[derive(Debug, Clone)]
pub struct MetricsStore {
    pub(crate) pool: SqlitePool,
}

/// One raw chunk row: `(series_id, chunk_start, samples)`.
pub type RawRow = (i64, i64, [f32; 60]);
/// One 1m row: `(series_id, hour_start, 60 aggs)`.
pub type M1Row = (i64, i64, Vec<Agg>);

const UPSERT_RAW: &str = "INSERT INTO metric_raw (series_id, chunk_start, samples) VALUES (?, ?, ?) \
     ON CONFLICT (series_id, chunk_start) DO UPDATE SET samples = excluded.samples";
const UPSERT_1M: &str = "INSERT INTO metric_1m (series_id, hour_start, samples) VALUES (?, ?, ?) \
     ON CONFLICT (series_id, hour_start) DO UPDATE SET samples = excluded.samples";

impl MetricsStore {
    /// Opens (creating if missing) `metrics.db` at `path`, applies migrations
    /// and restricts the file to its owner (0600).
    pub async fn open(path: &Path) -> anyhow::Result<MetricsStore> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_millis(5000))
            .pragma("cache_size", "-2048");
        let pool = SqlitePoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .connect_with(options)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        restrict_permissions(path)?;
        Ok(MetricsStore { pool })
    }

    /// Registers `key` (or refreshes `last_seen_at`) and returns its id.
    /// `None` when the series cap is reached and the key is new.
    pub async fn ensure_series(
        &self,
        key: &SeriesKey,
        kind: Kind,
        unit: &str,
        now: i64,
    ) -> Result<Option<i64>, StoreError> {
        let updated: Option<(i64,)> =
            sqlx::query_as("UPDATE metric_series SET last_seen_at = ? WHERE key = ? RETURNING id")
                .bind(now)
                .bind(key.as_str())
                .fetch_optional(&self.pool)
                .await?;
        if let Some((id,)) = updated {
            return Ok(Some(id));
        }
        let inserted: Option<(i64,)> = sqlx::query_as(
            "INSERT INTO metric_series (key, kind, unit, last_seen_at) \
             SELECT ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM metric_series) < ? RETURNING id",
        )
        .bind(key.as_str())
        .bind(kind.as_str())
        .bind(unit)
        .bind(now)
        .bind(MAX_SERIES)
        .fetch_optional(&self.pool)
        .await?;
        Ok(inserted.map(|(id,)| id))
    }

    /// Upserts raw chunks `(series_id, chunk_start, samples)` in one transaction.
    pub async fn upsert_raw(&self, rows: &[RawRow]) -> Result<(), StoreError> {
        self.write_batch(rows, &[]).await
    }

    /// Upserts 1m rows `(series_id, hour_start, aggs)` in one transaction.
    pub async fn upsert_1m(&self, rows: &[M1Row]) -> Result<(), StoreError> {
        self.write_batch(&[], rows).await
    }

    /// Writes raw and 1m rows in a single transaction (the sampler flush).
    pub async fn write_batch(&self, raw: &[RawRow], m1: &[M1Row]) -> Result<(), StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        upsert_raw_tx(&mut tx, raw).await?;
        upsert_1m_tx(&mut tx, m1).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Series whose key starts with `prefix`, ordered by key.
    pub async fn series_by_prefix(
        &self,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<SeriesRow>, StoreError> {
        Ok(sqlx::query_as(
            "SELECT id, key, kind, unit, last_seen_at FROM metric_series \
             WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key LIMIT ?2",
        )
        .bind(prefix)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?)
    }
}

/// Raw upserts inside a caller-owned transaction.
pub async fn upsert_raw_tx(
    tx: &mut Transaction<'_, Sqlite>,
    rows: &[RawRow],
) -> Result<(), StoreError> {
    for (series_id, chunk_start, v) in rows {
        sqlx::query(UPSERT_RAW)
            .bind(series_id)
            .bind(chunk_start)
            .bind(pack_raw(v))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// 1m upserts inside a caller-owned transaction.
pub async fn upsert_1m_tx(
    tx: &mut Transaction<'_, Sqlite>,
    rows: &[M1Row],
) -> Result<(), StoreError> {
    for (series_id, hour_start, aggs) in rows {
        sqlx::query(UPSERT_1M)
            .bind(series_id)
            .bind(hour_start)
            .bind(pack_aggs(aggs))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

fn restrict_permissions(path: &Path) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let side = std::path::PathBuf::from(name);
        if side.exists() {
            std::fs::set_permissions(&side, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}
