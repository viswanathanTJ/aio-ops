use aio_ops_audit::LocalKey;
use aio_ops_auth::{Role, breakglass, enrol, passkeys, recovery, sessions, users};
use aio_ops_db::{
    open,
    sqlx::{self, SqlitePool},
};

async fn setup() -> (tempfile::TempDir, SqlitePool, LocalKey, String) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let key = LocalKey::load_or_create(&dir.path().join("local.key")).unwrap();
    let mut c = pool.acquire().await.unwrap();
    let u = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    drop(c);
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
         VALUES ('p1', ?, x'01', '{}', 'k', 1)",
    )
    .bind(&u.id)
    .execute(&pool)
    .await
    .unwrap();
    let mut c = pool.acquire().await.unwrap();
    sessions::create(&mut c, &u.id, None, None, 10)
        .await
        .unwrap();
    drop(c);
    recovery::replace(&pool, &key, &u.id, &recovery::generate(), 10)
        .await
        .unwrap();
    (dir, pool, key, u.id)
}

async fn counts(pool: &SqlitePool, uid: &str) -> (i64, i64, i64) {
    let mut c = pool.acquire().await.unwrap();
    let keys = passkeys::count(&mut c, uid).await.unwrap();
    let live = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(uid)
    .fetch_one(&mut *c)
    .await
    .unwrap();
    let codes = recovery::remaining(&mut c, uid).await.unwrap();
    (keys, live, codes)
}

#[tokio::test]
async fn reset_clears_credentials_and_issues_one_link() {
    let (_d, pool, _key, uid) = setup().await;
    assert_eq!(counts(&pool, &uid).await, (1, 1, 10));
    let first = breakglass::reset_passkeys(&pool, &uid, "root", 100)
        .await
        .unwrap();
    assert_eq!(counts(&pool, &uid).await, (0, 0, 0));
    let mut c = pool.acquire().await.unwrap();
    let (link, user) = enrol::check(&mut c, &first, 101).await.unwrap().unwrap();
    assert_eq!(user, uid);
    assert!(!link.is_empty());
    assert!(
        enrol::check(&mut c, &first, 100 + enrol::ENROL_TTL_S)
            .await
            .unwrap()
            .is_none()
    );
    drop(c);
    // A second reset retires the first link.
    let second = breakglass::reset_passkeys(&pool, &uid, "root", 200)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(enrol::check(&mut c, &first, 201).await.unwrap().is_none());
    assert!(enrol::check(&mut c, &second, 201).await.unwrap().is_some());
}

#[tokio::test]
async fn complete_is_single_use() {
    let (_d, pool, _key, uid) = setup().await;
    let token = breakglass::reset_passkeys(&pool, &uid, "root", 100)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    let (link, _) = enrol::check(&mut c, &token, 101).await.unwrap().unwrap();
    assert!(enrol::complete(&mut c, &link, 102).await.unwrap());
    assert!(!enrol::complete(&mut c, &link, 103).await.unwrap());
    assert!(enrol::check(&mut c, &token, 103).await.unwrap().is_none());
}

#[tokio::test]
async fn reset_is_atomic() {
    let (_d, pool, _key, uid) = setup().await;
    // Make the last step fail: everything before it must roll back.
    sqlx::query("DROP TABLE enrolment_links")
        .execute(&pool)
        .await
        .unwrap();
    let before = counts(&pool, &uid).await;
    assert_eq!(before, (1, 1, 10));
    breakglass::reset_passkeys(&pool, &uid, "root", 100)
        .await
        .unwrap_err();
    assert_eq!(counts(&pool, &uid).await, before);
}
