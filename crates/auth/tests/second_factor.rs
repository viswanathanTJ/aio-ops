use std::{net::IpAddr, sync::Arc};

use aio_ops_audit::LocalKey;
use aio_ops_auth::{
    AuthError, Role,
    password::Passwords,
    second_factor,
    totp::{self, TotpSecret},
    users,
};
use aio_ops_db::{
    open,
    sqlx::{self, SqlitePool},
};

const PW: &str = "correct horse battery";
const NOW: i64 = 1_800_000_000;

async fn setup() -> (tempfile::TempDir, SqlitePool, LocalKey, Passwords, String) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let key = LocalKey::load_or_create(&dir.path().join("local.key")).unwrap();
    let passwords = Passwords::new();
    let mut c = pool.acquire().await.unwrap();
    let u = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    users::set_password_hash(&mut c, &u.id, Some(&passwords.hash(PW).await.unwrap()))
        .await
        .unwrap();
    users::create(&mut c, "pkonly", "Pk", None, Role::Viewer, 1)
        .await
        .unwrap();
    (dir, pool, key, passwords, u.id)
}

fn ip() -> IpAddr {
    "192.0.2.7".parse().unwrap()
}

async fn failures(pool: &SqlitePool, key: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT count FROM auth_failures WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn verify_password_ok_and_wrong() {
    let (_d, pool, _k, pw, _id) = setup().await;
    let u = second_factor::verify_password(&pool, &pw, " Owner", PW, ip(), NOW)
        .await
        .unwrap();
    assert_eq!(u.username, "owner");
    assert_eq!(
        failures(&pool, "pw:user:owner").await,
        None,
        "success records nothing"
    );
    let err = second_factor::verify_password(&pool, &pw, "owner", "wrong horse battery", ip(), NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Mismatch));
    assert_eq!(failures(&pool, "pw:user:owner").await, Some(1));
}

#[tokio::test]
async fn verify_password_unknown_and_passkey_only_users_take_dummy_path() {
    let (_d, pool, _k, pw, _id) = setup().await;
    for name in ["nobody", "pkonly", "!!"] {
        let err = second_factor::verify_password(&pool, &pw, name, PW, ip(), NOW)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Mismatch), "{name}");
    }
    assert_eq!(failures(&pool, "pw:user:nobody").await, Some(1));
    assert_eq!(failures(&pool, "pw:user:pkonly").await, Some(1));
    assert_eq!(failures(&pool, "pw:ip:192.0.2.7").await, Some(3));
}

#[tokio::test]
async fn verify_password_locks_on_fifth() {
    let (_d, pool, _k, pw, _id) = setup().await;
    for _ in 0..4 {
        let e =
            second_factor::verify_password(&pool, &pw, "owner", "wrong horse battery", ip(), NOW)
                .await
                .unwrap_err();
        assert!(matches!(e, AuthError::Mismatch));
    }
    let e = second_factor::verify_password(&pool, &pw, "owner", "wrong horse battery", ip(), NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, AuthError::Locked { until } if until == NOW + 900));
    // Even the right password is refused while locked.
    let e = second_factor::verify_password(&pool, &pw, "owner", PW, ip(), NOW + 1)
        .await
        .unwrap_err();
    assert!(matches!(e, AuthError::Locked { .. }));
    let mut c = pool.acquire().await.unwrap();
    second_factor::clear_user_lock(&mut c, "owner")
        .await
        .unwrap();
    assert_eq!(failures(&pool, "pw:user:owner").await, None);
}

async fn with_totp(pool: &SqlitePool, key: &LocalKey, id: &str) -> TotpSecret {
    let secret = TotpSecret::generate();
    let mut c = pool.acquire().await.unwrap();
    users::set_totp(&mut c, key, id, &secret).await.unwrap();
    secret
}

#[tokio::test]
async fn verify_totp_replay_rejected() {
    let (_d, pool, key, _pw, id) = setup().await;
    let secret = with_totp(&pool, &key, &id).await;
    let code = totp::code_at(&secret, NOW);
    second_factor::verify_totp(&pool, &key, &id, &code, ip(), NOW)
        .await
        .unwrap();
    let e = second_factor::verify_totp(&pool, &key, &id, &code, ip(), NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, AuthError::Mismatch));
    assert_eq!(failures(&pool, "pw:user:owner").await, Some(1));
}

#[tokio::test]
async fn verify_totp_wrong_code_and_lock() {
    let (_d, pool, key, _pw, id) = setup().await;
    with_totp(&pool, &key, &id).await;
    for _ in 0..4 {
        let e = second_factor::verify_totp(&pool, &key, &id, "000000", ip(), NOW)
            .await
            .unwrap_err();
        assert!(matches!(e, AuthError::Mismatch | AuthError::Locked { .. }));
    }
    let e = second_factor::verify_totp(&pool, &key, &id, "000000", ip(), NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, AuthError::Locked { .. }), "{e:?}");
}

#[tokio::test]
async fn concurrent_verify_totp_same_code_one_wins() {
    let (_d, pool, key, _pw, id) = setup().await;
    let secret = with_totp(&pool, &key, &id).await;
    let code = totp::code_at(&secret, NOW);
    let key = Arc::new(key);
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let (pool, key, id, code) = (pool.clone(), key.clone(), id.clone(), code.clone());
            tokio::spawn(async move {
                second_factor::verify_totp(&pool, &key, &id, &code, ip(), NOW).await
            })
        })
        .collect();
    let mut wins = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => wins += 1,
            Err(e) => assert!(matches!(e, AuthError::Mismatch | AuthError::Locked { .. })),
        }
    }
    assert_eq!(wins, 1);
}
