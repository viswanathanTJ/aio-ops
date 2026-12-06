use aio_ops_auth::{
    AuthError, Role,
    users::{self, fold_username},
};
use aio_ops_db::open;

async fn pool() -> (tempfile::TempDir, aio_ops_db::sqlx::SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    (dir, pool)
}

#[test]
fn fold_username_cases() {
    assert_eq!(fold_username(" Owner ").unwrap(), "owner");
    assert_eq!(fold_username("a.b-c_9").unwrap(), "a.b-c_9");
    for bad in ["a", "-x", "has space", "é", "\u{212a}x", &"a".repeat(33)] {
        assert!(
            matches!(fold_username(bad), Err(AuthError::Validation(_))),
            "{bad}"
        );
    }
    assert!(fold_username(&"a".repeat(32)).is_ok());
}

#[tokio::test]
async fn duplicate_username_case_insensitive() {
    let (_d, pool) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let first = users::create(&mut c, "owner", "Owner", None, Role::Owner, 10)
        .await
        .unwrap();
    let err = users::create(&mut c, "OWNER", "Other", None, Role::Viewer, 11)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(m) if m == "That username is taken."));
    let found = users::by_username(&mut c, " OWNER ")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, first.id);
    assert!(users::by_username(&mut c, "!!").await.unwrap().is_none());
}

#[test]
fn user_handle_roundtrip() {
    let id = ulid::Ulid::generate().to_string();
    let handle = users::user_handle(&id).unwrap();
    assert_eq!(handle.as_bytes().len(), 16);
    assert_eq!(users::id_from_handle(handle), id);
}

#[test]
fn user_handle_rejects_non_ulid() {
    assert!(matches!(
        users::user_handle("nope"),
        Err(AuthError::Validation(_))
    ));
}

#[tokio::test]
async fn new_user_has_no_totp_step() {
    let (_d, pool) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let u = users::create(
        &mut c,
        "owner",
        "Owner",
        Some("o@ops.example.com"),
        Role::Owner,
        5,
    )
    .await
    .unwrap();
    assert_eq!(u.totp_last_step, None);
    assert!(!u.has_password && !u.totp_enabled);
    assert_eq!(u.created_at, 5);
    assert_eq!(u.email.as_deref(), Some("o@ops.example.com"));
    assert_eq!(users::by_id(&mut c, &u.id).await.unwrap().unwrap(), u);
}

#[tokio::test]
async fn set_profile_and_list() {
    let (_d, pool) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let a = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    users::create(&mut c, "bob", "Bob", None, Role::Viewer, 2)
        .await
        .unwrap();
    let up = users::set_profile(&mut c, &a.id, "Alice", "Alice A", Some("a@ops.example.com"))
        .await
        .unwrap();
    assert_eq!(
        (up.username.as_str(), up.display_name.as_str()),
        ("alice", "Alice A")
    );
    let err = users::set_profile(&mut c, &a.id, "bob", "x", None)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(_)));
    let err = users::set_profile(&mut c, "missing", "zed", "x", None)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::NotFound));
    let names: Vec<_> = users::list(&mut c)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.username)
        .collect();
    assert_eq!(names, ["alice", "bob"]);
}

#[tokio::test]
async fn clear_totp_and_password_missing_user_is_not_found() {
    let (_d, pool) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let err = users::clear_totp_and_password(&mut c, "01J0000000000000000000000X")
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::NotFound), "{err:?}");
}

#[tokio::test]
async fn reserved_usernames_are_refused_in_any_case() {
    let (_d, pool) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    for name in ["system", "CLI", " Anonymous "] {
        let err = users::create(&mut c, name, "X", None, Role::Viewer, 1)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Validation(_)), "{name}: {err:?}");
        let err = users::create_disabled(&mut c, name, "X", None, Role::Viewer, 1)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Validation(_)), "{name}: {err:?}");
    }
    assert!(
        users::by_username(&mut c, "system")
            .await
            .unwrap()
            .is_none()
    );
    users::create(&mut c, "systems", "X", None, Role::Viewer, 1)
        .await
        .unwrap();
}
