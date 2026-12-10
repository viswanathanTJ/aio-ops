// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Connections for writes that remove key material (ruling C42): the stub
//! rewrap's DELETE, and the keyring `INSERT OR REPLACE` that `recover` and
//! `rotate_unlock` run over an old unlock slot.
//!
//! SQLite leaves deleted rows in free pages and old page images in the WAL
//! until they are reused. On such a connection `PRAGMA secure_delete=ON`
//! zeroes deleted content, and a best-effort `PRAGMA wal_checkpoint(TRUNCATE)`
//! after commit moves the WAL into the main file and truncates it, so the old
//! blobs do not linger in either file. Older backups still hold them.
//!
//! Use:
//! ```ignore
//! let mut conn = aio_ops_vault::db::secure_conn(&pool).await?;
//! let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
//! // … DELETE / REPLACE, audit row …
//! tx.commit().await?;
//! conn.finish().await; // checkpoint, then secure_delete back to its old value
//! ```
//! A caller with its own connection (the CLI's `synchronous=FULL` one) calls
//! [`enable_secure_delete`] before `BEGIN` and [`checkpoint_truncate`] after
//! commit instead. A pragma never runs inside the transaction.

use std::ops::{Deref, DerefMut};

use aio_ops_db::sqlx::pool::PoolConnection;
use aio_ops_db::sqlx::{self, Sqlite, SqliteConnection, SqlitePool};

/// Turns `secure_delete` on for this connection; returns the value it had
/// (`0` off, `1` on, `2` fast), to restore later.
///
/// # Errors
/// The database error; call this outside any transaction.
pub async fn enable_secure_delete(c: &mut SqliteConnection) -> Result<i64, sqlx::Error> {
    let prior: i64 = sqlx::query_scalar("PRAGMA secure_delete")
        .fetch_one(&mut *c)
        .await?;
    sqlx::query("PRAGMA secure_delete=ON")
        .execute(&mut *c)
        .await?;
    Ok(prior)
}

/// Whether `secure_delete` is on for this connection.
///
/// # Errors
/// The database error.
pub async fn secure_delete_on(c: &mut SqliteConnection) -> Result<bool, sqlx::Error> {
    let v: i64 = sqlx::query_scalar("PRAGMA secure_delete")
        .fetch_one(c)
        .await?;
    Ok(v == 1)
}

/// Best-effort `PRAGMA wal_checkpoint(TRUNCATE)` after a commit. A failure,
/// or a checkpoint a reader blocked (`busy = 1` in its result row), is
/// logged at debug and otherwise ignored. Returns whether it completed.
pub async fn checkpoint_truncate(c: &mut SqliteConnection) -> bool {
    match sqlx::query_as::<_, (i64, i64, i64)>("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(c)
        .await
    {
        Ok((0, _, _)) => true,
        Ok((busy, log, done)) => {
            tracing::debug!(busy, log, done, "vault wal checkpoint did not complete");
            false
        }
        Err(e) => {
            tracing::debug!(error = %e, "vault wal checkpoint failed");
            false
        }
    }
}

/// A pooled connection with `secure_delete` on. Begin the write transaction
/// on it, commit, then call [`SecureConn::finish`]. Dropped without
/// `finish`, the connection goes back to the pool with `secure_delete` still
/// on, which is only slower.
pub struct SecureConn {
    conn: PoolConnection<Sqlite>,
    prior: i64,
}

/// One connection from `pool` with `PRAGMA secure_delete=ON`.
///
/// # Errors
/// The database error.
pub async fn secure_conn(pool: &SqlitePool) -> Result<SecureConn, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let prior = enable_secure_delete(&mut conn).await?;
    Ok(SecureConn { conn, prior })
}

impl SecureConn {
    /// After commit: [`checkpoint_truncate`], then `secure_delete` back to
    /// its value before [`secure_conn`] (a failure there is logged at debug).
    pub async fn finish(mut self) {
        checkpoint_truncate(&mut self.conn).await;
        let reset = match self.prior {
            1 => "PRAGMA secure_delete=ON",
            2 => "PRAGMA secure_delete=FAST",
            _ => "PRAGMA secure_delete=OFF",
        };
        if let Err(e) = sqlx::query(reset).execute(&mut *self.conn).await {
            tracing::debug!(error = %e, "secure_delete not reset");
        }
    }
}

impl Deref for SecureConn {
    type Target = SqliteConnection;

    fn deref(&self) -> &SqliteConnection {
        &self.conn
    }
}

impl DerefMut for SecureConn {
    fn deref_mut(&mut self) -> &mut SqliteConnection {
        &mut self.conn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn secure_conn_turns_the_pragma_on_and_finish_restores_it() {
        use aio_ops_db::sqlx::sqlite::{
            SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions,
        };
        let dir = tempfile::tempdir().unwrap();
        // One connection, so every acquire sees the same one.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("t.db"))
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal),
            )
            .await
            .unwrap();
        let prior: i64 = sqlx::query_scalar("PRAGMA secure_delete")
            .fetch_one(&pool)
            .await
            .unwrap();
        let mut conn = secure_conn(&pool).await.unwrap();
        assert!(secure_delete_on(&mut conn).await.unwrap());
        assert_eq!(conn.prior, prior);
        assert!(checkpoint_truncate(&mut conn).await);
        conn.finish().await;
        let after: i64 = sqlx::query_scalar("PRAGMA secure_delete")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, prior);
    }
}
