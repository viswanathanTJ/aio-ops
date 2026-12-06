use aio_ops_auth::{
    AuthError, Role, User, invites,
    sessions::{self, IDLE_S},
    settings::{self, AuthMethods},
    user_admin::{self, LAST_OWNER, NOT_SELF, PENDING},
    users,
};
use aio_ops_db::{
    open,
    sqlx::{self, SqlitePool},
};

const NOW: i64 = 1_800_000_000;

async fn setup() -> (tempfile::TempDir, SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    (dir, pool)
}

async fn user(pool: &SqlitePool, name: &str, role: Role) -> User {
    let mut c = pool.acquire().await.unwrap();
    users::create(&mut c, name, name, None, role, 1)
        .await
        .unwrap()
}

fn is_conflict(r: &Result<impl std::fmt::Debug, AuthError>, msg: &str) -> bool {
    matches!(r, Err(AuthError::Conflict(m)) if m == msg)
}

async fn live(pool: &SqlitePool, u: &User) -> usize {
    let mut c = pool.acquire().await.unwrap();
    sessions::list_for_user(&mut c, &u.id, NOW)
        .await
        .unwrap()
        .len()
}

async fn session(pool: &SqlitePool, u: &User) {
    let mut c = pool.acquire().await.unwrap();
    sessions::create(&mut c, &u.id, None, None, NOW)
        .await
        .unwrap();
}

#[tokio::test]
async fn sole_owner_cannot_demote_self() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    let r = user_admin::change_role(&mut c, &a, &a.id, Role::Operator, NOW).await;
    assert!(is_conflict(&r, LAST_OWNER), "{r:?}");
    assert_eq!(
        users::by_id(&mut c, &a.id).await.unwrap().unwrap().role,
        Role::Owner
    );
}

#[tokio::test]
async fn owner_can_demote_self_when_another_owner_exists() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    user(&pool, "bob", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    let ch = user_admin::change_role(&mut c, &a, &a.id, Role::Viewer, NOW)
        .await
        .unwrap();
    assert_eq!((ch.from, ch.to), (Role::Owner, Role::Viewer));
    assert_eq!(users::enabled_owner_count(&mut c).await.unwrap(), 1);
}

#[tokio::test]
async fn guard_counts_only_enabled_owners() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let b = user(&pool, "bob", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    users::set_disabled(&mut c, &b.id, Some(5)).await.unwrap();
    assert_eq!(users::enabled_owner_count(&mut c).await.unwrap(), 1);
    let r = user_admin::change_role(&mut c, &a, &a.id, Role::Operator, NOW).await;
    assert!(is_conflict(&r, LAST_OWNER), "{r:?}");
}

#[tokio::test]
async fn guard_also_covers_disable_and_remove() {
    let (_d, pool) = setup().await;
    let owner = user(&pool, "alice", Role::Owner).await;
    let actor = user(&pool, "oscar", Role::Operator).await;
    let mut c = pool.acquire().await.unwrap();
    let r = user_admin::set_disabled(&mut c, &actor, &owner.id, true, NOW).await;
    assert!(is_conflict(&r, LAST_OWNER), "{r:?}");
    let r = user_admin::remove(&mut c, &actor, &owner.id).await;
    assert!(is_conflict(&r, LAST_OWNER), "{r:?}");
    assert!(users::by_id(&mut c, &owner.id).await.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_self_demotions_one_wins() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let b = user(&pool, "bob", Role::Owner).await;
    let mut tasks = Vec::new();
    for who in [a, b] {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let r = user_admin::change_role(&mut tx, &who, &who.id, Role::Viewer, NOW).await;
            if r.is_ok() {
                tx.commit().await.unwrap();
            }
            r
        }));
    }
    let (mut ok, mut conflict) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(AuthError::Conflict(m)) if m == LAST_OWNER => conflict += 1,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!((ok, conflict), (1, 1));
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(users::enabled_owner_count(&mut c).await.unwrap(), 1);
}

#[tokio::test]
async fn cannot_disable_or_remove_self() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    user(&pool, "bob", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    for disabled in [true, false] {
        let r = user_admin::set_disabled(&mut c, &a, &a.id, disabled, NOW).await;
        assert!(is_conflict(&r, NOT_SELF), "{r:?}");
    }
    let r = user_admin::remove(&mut c, &a, &a.id).await;
    assert!(is_conflict(&r, NOT_SELF), "{r:?}");
}

#[tokio::test]
async fn role_change_revokes_target_sessions_only_when_changed() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let t = user(&pool, "tina", Role::Operator).await;
    session(&pool, &t).await;
    session(&pool, &a).await;
    let mut c = pool.acquire().await.unwrap();
    let same = user_admin::change_role(&mut c, &a, &t.id, Role::Operator, NOW)
        .await
        .unwrap();
    assert_eq!((same.from, same.to), (Role::Operator, Role::Operator));
    assert_eq!(live(&pool, &t).await, 1);
    user_admin::change_role(&mut c, &a, &t.id, Role::Viewer, NOW)
        .await
        .unwrap();
    assert_eq!(live(&pool, &t).await, 0);
    assert_eq!(live(&pool, &a).await, 1);
    assert_eq!(
        users::by_id(&mut c, &t.id).await.unwrap().unwrap().role,
        Role::Viewer
    );
}

#[tokio::test]
async fn own_role_change_leaves_sessions_for_the_caller_to_rotate() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    user(&pool, "bob", Role::Owner).await;
    session(&pool, &a).await;
    let mut c = pool.acquire().await.unwrap();
    user_admin::change_role(&mut c, &a, &a.id, Role::Viewer, NOW)
        .await
        .unwrap();
    assert_eq!(live(&pool, &a).await, 1);
}

#[tokio::test]
async fn disable_revokes_sessions_and_enable_restores_signin_eligibility() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let t = user(&pool, "tina", Role::Operator).await;
    let mut c = pool.acquire().await.unwrap();
    let (token, _s) = sessions::create(&mut c, &t.id, None, None, NOW)
        .await
        .unwrap();
    assert!(
        user_admin::set_disabled(&mut c, &a, &t.id, true, NOW + 1)
            .await
            .unwrap()
    );
    assert!(
        !user_admin::set_disabled(&mut c, &a, &t.id, true, NOW + 2)
            .await
            .unwrap()
    );
    let got = users::by_id(&mut c, &t.id).await.unwrap().unwrap();
    assert_eq!(got.disabled_at, Some(NOW + 1));
    assert!(
        sessions::lookup(&mut c, &token, NOW + 3, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        user_admin::set_disabled(&mut c, &a, &t.id, false, NOW + 4)
            .await
            .unwrap()
    );
    assert!(
        !user_admin::set_disabled(&mut c, &a, &t.id, false, NOW + 5)
            .await
            .unwrap()
    );
    assert_eq!(
        users::by_id(&mut c, &t.id)
            .await
            .unwrap()
            .unwrap()
            .disabled_at,
        None
    );
    // The revoked session stays dead; signing in again makes a new one.
    assert!(
        sessions::lookup(&mut c, &token, NOW + 6, true)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn pending_user_cannot_be_enabled_or_role_changed() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    let (_t, inv) = invites::create(&mut c, Role::Viewer, None, &a.id, NOW)
        .await
        .unwrap();
    let p = invites::claim(&mut c, &inv.id, "pend", "P", None, NOW)
        .await
        .unwrap();
    let r = user_admin::set_disabled(&mut c, &a, &p.id, false, NOW).await;
    assert!(is_conflict(&r, PENDING), "{r:?}");
    let r = user_admin::change_role(&mut c, &a, &p.id, Role::Operator, NOW).await;
    assert!(is_conflict(&r, PENDING), "{r:?}");
    invites::complete(&mut c, &inv.id, NOW + 1).await.unwrap();
    user_admin::change_role(&mut c, &a, &p.id, Role::Operator, NOW + 2)
        .await
        .unwrap();
}

#[tokio::test]
async fn remove_cascades_passkeys_and_sessions() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let t = user(&pool, "tina", Role::Viewer).await;
    session(&pool, &t).await;
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
         VALUES ('p1', ?, x'01', '{}', 'k', 1)",
    )
    .bind(&t.id)
    .execute(&pool)
    .await
    .unwrap();
    let mut c = pool.acquire().await.unwrap();
    let gone = user_admin::remove(&mut c, &a, &t.id).await.unwrap();
    assert_eq!(gone.id, t.id);
    for sql in [
        "SELECT COUNT(*) FROM passkeys WHERE user_id = ?",
        "SELECT COUNT(*) FROM sessions WHERE user_id = ?",
    ] {
        let n: i64 = sqlx::query_scalar(sql)
            .bind(&t.id)
            .fetch_one(&mut *c)
            .await
            .unwrap();
        assert_eq!(n, 0, "{sql}");
    }
    let r = user_admin::remove(&mut c, &a, &t.id).await;
    assert!(matches!(r, Err(AuthError::NotFound)));
}

#[tokio::test]
async fn overview_counts() {
    let (_d, pool) = setup().await;
    let viewer = user(&pool, "aaron", Role::Viewer).await;
    let owner = user(&pool, "zed", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    for n in 0..2 {
        sqlx::query(
            "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
             VALUES (?, ?, ?, '{}', 'k', 1)",
        )
        .bind(format!("p{n}"))
        .bind(&owner.id)
        .bind(vec![n as u8])
        .execute(&mut *c)
        .await
        .unwrap();
    }
    let (_t, live_s) = sessions::create(&mut c, &owner.id, None, None, NOW)
        .await
        .unwrap();
    let (_t, revoked) = sessions::create(&mut c, &owner.id, None, None, NOW)
        .await
        .unwrap();
    sessions::revoke(&mut c, &revoked.id, NOW + 1)
        .await
        .unwrap();
    sessions::create(&mut c, &owner.id, None, None, NOW - IDLE_S - 10)
        .await
        .unwrap();
    let (_t, inv) = invites::create(&mut c, Role::Viewer, None, &owner.id, NOW)
        .await
        .unwrap();
    invites::claim(&mut c, &inv.id, "pend", "P", None, NOW)
        .await
        .unwrap();

    let ov = user_admin::overview(&mut c, NOW + 2).await.unwrap();
    let names: Vec<_> = ov.iter().map(|o| o.user.username.as_str()).collect();
    assert_eq!(names, ["zed", "aaron", "pend"]);
    assert_eq!((ov[0].passkey_count, ov[0].live_sessions), (2, 1));
    assert!(
        ov[0]
            .last_active_at
            .is_some_and(|t| t >= live_s.last_seen_at)
    );
    assert!(!ov[0].pending);
    assert_eq!(
        (
            ov[1].passkey_count,
            ov[1].live_sessions,
            ov[1].last_active_at
        ),
        (0, 0, None)
    );
    assert_eq!(ov[1].user.id, viewer.id);
    assert!(ov[2].pending);
}

#[tokio::test]
async fn a_disabled_owner_can_be_demoted_and_removed_while_another_owner_is_enabled() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let b = user(&pool, "bob", Role::Owner).await;
    let c2 = user(&pool, "carol", Role::Owner).await;
    let mut c = pool.acquire().await.unwrap();
    users::set_disabled(&mut c, &b.id, Some(5)).await.unwrap();
    users::set_disabled(&mut c, &c2.id, Some(5)).await.unwrap();
    let ch = user_admin::change_role(&mut c, &a, &b.id, Role::Viewer, NOW)
        .await
        .unwrap();
    assert_eq!((ch.from, ch.to), (Role::Owner, Role::Viewer));
    let gone = user_admin::remove(&mut c, &a, &c2.id).await.unwrap();
    assert_eq!(gone.id, c2.id);
    assert_eq!(users::enabled_owner_count(&mut c).await.unwrap(), 1);
}

async fn set_methods(pool: &SqlitePool, passkey: bool, password_totp: bool) {
    let mut c = pool.acquire().await.unwrap();
    settings::set_auth_methods(
        &mut c,
        AuthMethods {
            passkey,
            password_totp,
        },
    )
    .await
    .unwrap();
}

/// Gives `u` a password and an authenticator app (placeholder values: only
/// their presence matters to the guard).
async fn password_and_totp(pool: &SqlitePool, u: &User) {
    sqlx::query("UPDATE users SET password_hash = 'x', totp_secret = X'00' WHERE id = ?")
        .bind(&u.id)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn promotion_to_owner_needs_a_usable_sign_in_method() {
    let (_d, pool) = setup().await;
    let a = user(&pool, "alice", Role::Owner).await;
    let t = user(&pool, "tom", Role::Operator).await;
    let mut c = pool.acquire().await.unwrap();
    let both = AuthMethods {
        passkey: true,
        password_totp: true,
    };
    let r = user_admin::change_role(&mut c, &a, &t.id, Role::Owner, NOW).await;
    assert!(is_conflict(&r, user_admin::no_sign_in(both)), "{r:?}");

    password_and_totp(&pool, &t).await;
    set_methods(&pool, true, false).await;
    let passkey_only = AuthMethods {
        passkey: true,
        password_totp: false,
    };
    let r = user_admin::change_role(&mut c, &a, &t.id, Role::Owner, NOW).await;
    assert!(
        is_conflict(&r, user_admin::no_sign_in(passkey_only)),
        "{r:?}"
    );
    assert_eq!(
        users::by_id(&mut c, &t.id).await.unwrap().unwrap().role,
        Role::Operator
    );

    set_methods(&pool, true, true).await;
    let ch = user_admin::change_role(&mut c, &a, &t.id, Role::Owner, NOW)
        .await
        .unwrap();
    assert_eq!((ch.from, ch.to), (Role::Operator, Role::Owner));
}

#[test]
fn no_sign_in_copy_names_the_reason() {
    let m = |passkey, password_totp| {
        user_admin::no_sign_in(AuthMethods {
            passkey,
            password_totp,
        })
    };
    assert!(m(true, false).contains("Passkeys are the only sign-in method"));
    assert!(m(false, true).contains("password and an authenticator app"));
    assert!(m(true, true).contains("a passkey, or a password"));
}
