use aio_ops_db::open;
use sqlx::Row;

async fn insert_audit(pool: &sqlx::SqlitePool) {
    sqlx::query(
        "INSERT INTO audit_log (ts, actor_kind, action, summary, result, prev_hash, hash) \
         VALUES ('2026-01-01T00:00:00Z', 'system', 'test', '{}', 'ok', x'00', x'01')",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn open_creates_wal_db() {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let mode: String = sqlx::query("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!(mode, "wal");
    let fk: i64 = sqlx::query("PRAGMA foreign_keys")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!(fk, 1);
}

#[tokio::test]
async fn audit_update_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    insert_audit(&pool).await;
    let err = sqlx::query("UPDATE audit_log SET action='x'")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"), "{err}");
    let err = sqlx::query("DELETE FROM audit_log")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"), "{err}");
}

/// The number of migration files, counted at run time so a lane's new
/// migration never needs an edit here. A reversible migration's `.down.sql`
/// is never applied, so it is not counted.
fn migration_files() -> i64 {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let n = std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "sql")
                && !e
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".down.sql")
        })
        .count();
    i64::try_from(n).unwrap()
}

async fn applied(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(pool)
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn open_twice_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    let first = open(&path).await.unwrap();
    insert_audit(&first).await;
    let applied_first = applied(&first).await;
    assert_eq!(applied_first, migration_files());
    first.close().await;
    let second = open(&path).await.unwrap();
    assert_eq!(applied(&second).await, applied_first);
    let rows: i64 = sqlx::query("SELECT COUNT(*) FROM audit_log")
        .fetch_one(&second)
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn migration_0002_creates_auth_tables() {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    for table in [
        "users",
        "passkeys",
        "recovery_codes",
        "enrolment_links",
        "sessions",
        "auth_failures",
        "setup_state",
        "setup_tokens",
        "allowlist",
        "auth_challenges",
    ] {
        let n: i64 =
            sqlx::query("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?")
                .bind(table)
                .fetch_one(&pool)
                .await
                .unwrap()
                .get(0);
        assert_eq!(n, 1, "missing table {table}");
    }
    let seeded: i64 = sqlx::query("SELECT count(*) FROM setup_state")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!(seeded, 1);
}

#[tokio::test]
async fn deleting_owner_keeps_setup_state_row() {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    sqlx::query("INSERT INTO users (id, username, display_name, role, created_at) VALUES ('u1', 'owner', 'Owner', 'owner', 1)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE setup_state SET owner_user_id = 'u1' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = 'u1'")
        .execute(&pool)
        .await
        .unwrap();
    let row = sqlx::query("SELECT owner_user_id FROM setup_state WHERE id = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.get::<Option<String>, _>(0), None);
}

#[tokio::test]
async fn migration_0003_creates_invites() {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let n: i64 =
        sqlx::query("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='invites'")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get(0);
    assert_eq!(n, 1);
    let idx: i64 = sqlx::query(
        "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='invites_user'",
    )
    .fetch_one(&pool)
    .await
    .unwrap()
    .get(0);
    assert_eq!(idx, 1);
}

#[tokio::test]
async fn invite_role_check_rejects_owner() {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let insert = |role: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO invites (id, token_hash, role, created_by, created_at, expires_at) \
                 VALUES (?, x'01', ?, 'u', 1, 2)",
            )
            .bind(role)
            .bind(role)
            .execute(&pool)
            .await
        }
    };
    assert!(insert("owner").await.is_err());
    assert!(insert("viewer").await.is_ok());
}
