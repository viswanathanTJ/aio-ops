//! Guards contracts §b.1 item 4: sqlx applies a migration whose version is
//! lower than one already applied. Lanes merge in any order and rely on this.
//! If a sqlx upgrade starts refusing late versions, this fails before any
//! install breaks.

use std::path::Path;

use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

fn write_migration(dir: &Path, version: i64, table: &str) {
    std::fs::write(
        dir.join(format!("{version:04}_{table}.sql")),
        format!("CREATE TABLE {table} (id INTEGER PRIMARY KEY);"),
    )
    .unwrap();
}

async fn applied_versions(pool: &sqlx::SqlitePool) -> Vec<i64> {
    sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn has_table(pool: &sqlx::SqlitePool, name: &str) -> bool {
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap();
    n == 1
}

#[tokio::test]
async fn late_lower_version_is_applied() {
    let data = tempfile::tempdir().unwrap();
    // A bare database, not `aio_ops_db::open`, which would apply the real migrations.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(data.path().join("order.db"))
                .create_if_missing(true),
        )
        .await
        .unwrap();
    let src = tempfile::tempdir().unwrap();

    write_migration(src.path(), 1, "first");
    write_migration(src.path(), 3, "third");
    Migrator::new(src.path())
        .await
        .unwrap()
        .run(&pool)
        .await
        .unwrap();
    assert_eq!(applied_versions(&pool).await, vec![1, 3]);
    assert!(!has_table(&pool, "second").await);

    // A lane merges a migration numbered below one that is already applied.
    write_migration(src.path(), 2, "second");
    Migrator::new(src.path())
        .await
        .unwrap()
        .run(&pool)
        .await
        .unwrap();

    assert!(
        has_table(&pool, "second").await,
        "version 2 must be applied late"
    );
    assert_eq!(applied_versions(&pool).await, vec![1, 2, 3]);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 3);
}
