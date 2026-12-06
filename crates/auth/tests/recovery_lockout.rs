use aio_ops_audit::LocalKey;
use aio_ops_auth::{
    AuthError, Role,
    guards::{self, Factors},
    lockout::{self, LOCK_S, MAX_FAILURES, WINDOW_S},
    recovery,
    settings::{self, AllowlistScope, AuthMethods},
    users,
};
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
    (dir, pool, key, u.id)
}

#[tokio::test]
async fn consume_accepts_display_form() {
    let (_d, pool, key, uid) = setup().await;
    let codes = recovery::generate();
    recovery::replace(&pool, &key, &uid, &codes, 5)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(
        recovery::consume(&mut c, &key, &uid, &codes[0], 6)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn consume_once() {
    let (_d, pool, key, uid) = setup().await;
    let codes = recovery::generate();
    recovery::replace(&pool, &key, &uid, &codes, 5)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 10);
    let lower = codes[3].to_lowercase().replace('-', " ");
    assert!(
        recovery::consume(&mut c, &key, &uid, &lower, 6)
            .await
            .unwrap()
    );
    assert!(
        !recovery::consume(&mut c, &key, &uid, &codes[3], 7)
            .await
            .unwrap()
    );
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 9);
    assert!(
        !recovery::consume(&mut c, &key, &uid, "garbage", 7)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn concurrent_consume_one_wins() {
    let (_d, pool, key, uid) = setup().await;
    let codes = recovery::generate();
    recovery::replace(&pool, &key, &uid, &codes, 5)
        .await
        .unwrap();
    let key = std::sync::Arc::new(key);
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let (pool, key, uid, code) = (pool.clone(), key.clone(), uid.clone(), codes[0].clone());
        tasks.push(tokio::spawn(async move {
            let mut c = pool.acquire().await.unwrap();
            recovery::consume(&mut c, &key, &uid, &code, 9)
                .await
                .unwrap()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1);
}

#[tokio::test]
async fn replace_invalidates_old_set() {
    let (_d, pool, key, uid) = setup().await;
    let old = recovery::generate();
    recovery::replace(&pool, &key, &uid, &old, 5).await.unwrap();
    let new = recovery::generate();
    recovery::replace(&pool, &key, &uid, &new, 6).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(
        !recovery::consume(&mut c, &key, &uid, &old[0], 7)
            .await
            .unwrap()
    );
    assert!(
        recovery::consume(&mut c, &key, &uid, &new[0], 7)
            .await
            .unwrap()
    );
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 9);
    recovery::delete_all(&mut c, &uid).await.unwrap();
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 0);
}

#[tokio::test]
async fn codes_not_stored_plain() {
    let (_d, pool, key, uid) = setup().await;
    let codes = recovery::generate();
    recovery::replace(&pool, &key, &uid, &codes, 5)
        .await
        .unwrap();
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT code_hash FROM recovery_codes")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 10);
    for (hash,) in rows {
        assert_eq!(hash.len(), 32);
        for c in &codes {
            let plain = c.replace('-', "");
            assert!(!hash.windows(plain.len()).any(|w| w == plain.as_bytes()));
        }
    }
}

#[tokio::test]
async fn lockout_fifth_failure_locks() {
    let (_d, pool, ..) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let keys = lockout::password_keys("owner", "10.0.0.1".parse().unwrap());
    assert_eq!(keys, ["pw:user:owner", "pw:ip:10.0.0.1"]);
    let now = 1_000;
    for _ in 0..MAX_FAILURES - 1 {
        assert_eq!(
            lockout::record_failure(&mut c, &keys, now).await.unwrap(),
            None
        );
        lockout::check(&mut c, &keys, now).await.unwrap();
    }
    assert_eq!(
        lockout::record_failure(&mut c, &keys, now).await.unwrap(),
        Some(now + LOCK_S)
    );
    assert!(matches!(
        lockout::check(&mut c, &keys, now + LOCK_S - 1).await,
        Err(AuthError::Locked { until }) if until == now + LOCK_S
    ));
    lockout::check(&mut c, &keys, now + LOCK_S).await.unwrap();
    assert_eq!(
        lockout::record_failure(&mut c, &keys, now + LOCK_S)
            .await
            .unwrap(),
        None
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count FROM auth_failures WHERE key = 'pw:user:owner'")
            .fetch_one(&mut *c)
            .await
            .unwrap();
    assert_eq!(count, 1);
    lockout::clear(&mut c, &keys).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_failures")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn failures_outside_window_dont_accumulate() {
    let (_d, pool, ..) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let keys = lockout::recovery_keys("10.0.0.1".parse().unwrap());
    assert_eq!(keys, ["rc:ip:10.0.0.1"]);
    for _ in 0..4 {
        assert_eq!(
            lockout::record_failure(&mut c, &keys, 100).await.unwrap(),
            None
        );
    }
    for _ in 0..4 {
        assert_eq!(
            lockout::record_failure(&mut c, &keys, 100 + WINDOW_S)
                .await
                .unwrap(),
            None
        );
    }
    lockout::check(&mut c, &keys, 100 + WINDOW_S).await.unwrap();
}

#[tokio::test]
async fn ip_key_locks_across_usernames() {
    let (_d, pool, ..) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let ip = "10.0.0.9".parse().unwrap();
    for i in 0..5 {
        let keys = lockout::password_keys(&format!("user{i}"), ip);
        let _ = lockout::record_failure(&mut c, &keys, 50).await.unwrap();
    }
    let fresh = lockout::password_keys("someone-else", ip);
    assert!(matches!(
        lockout::check(&mut c, &fresh, 51).await,
        Err(AuthError::Locked { .. })
    ));
}

#[tokio::test]
async fn case_variants_share_key() {
    let (_d, pool, ..) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let ip = "10.0.0.2".parse().unwrap();
    // The caller folds; the key built from "Owner " and "OWNER" must be one row.
    for raw in ["Owner ", "OWNER", "owner", "Owner", "oWNER"] {
        let folded = users::fold_username(raw).unwrap();
        lockout::record_failure(&mut c, &lockout::password_keys(&folded, ip), 70)
            .await
            .unwrap();
    }
    let k = lockout::password_keys("owner", "10.9.9.9".parse().unwrap());
    assert!(matches!(
        lockout::check(&mut c, &k, 71).await,
        Err(AuthError::Locked { .. })
    ));
}

#[tokio::test]
async fn settings_default_and_roundtrip() {
    let (_d, pool, ..) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let m = settings::auth_methods(&mut c).await.unwrap();
    assert_eq!(
        m,
        AuthMethods {
            passkey: true,
            password_totp: true
        }
    );
    assert_eq!(
        settings::allowlist_scope(&mut c).await.unwrap(),
        AllowlistScope::Panel
    );
    let off = AuthMethods {
        passkey: false,
        password_totp: true,
    };
    settings::set_auth_methods(&mut c, off).await.unwrap();
    settings::set_allowlist_scope(&mut c, AllowlistScope::SensitiveOnly)
        .await
        .unwrap();
    assert_eq!(settings::auth_methods(&mut c).await.unwrap(), off);
    assert_eq!(
        settings::allowlist_scope(&mut c).await.unwrap(),
        AllowlistScope::SensitiveOnly
    );
    let raw: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'allowlist.scope'")
            .fetch_one(&mut *c)
            .await
            .unwrap();
    assert_eq!(raw, "\"sensitive_only\"");
}

#[tokio::test]
async fn factors_counts_real_rows() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let f = guards::factors(&mut c, &uid).await.unwrap();
    assert_eq!(
        f,
        Factors {
            passkeys: 0,
            has_password: false,
            totp_enabled: false
        }
    );
    sqlx::query("INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) VALUES ('p1', ?, x'01', '{}', 'k', 1)")
        .bind(&uid)
        .execute(&mut *c)
        .await
        .unwrap();
    assert_eq!(guards::factors(&mut c, &uid).await.unwrap().passkeys, 1);
    assert!(matches!(
        guards::factors(&mut c, "nope").await,
        Err(AuthError::NotFound)
    ));
}

#[test]
fn usable_truth_table() {
    let both = AuthMethods {
        passkey: true,
        password_totp: true,
    };
    let no_pk = AuthMethods {
        passkey: false,
        password_totp: true,
    };
    let no_pw = AuthMethods {
        passkey: true,
        password_totp: false,
    };
    let pk_only = Factors {
        passkeys: 1,
        has_password: false,
        totp_enabled: false,
    };
    let pw_only = Factors {
        passkeys: 0,
        has_password: true,
        totp_enabled: true,
    };
    let pw_no_totp = Factors {
        passkeys: 0,
        has_password: true,
        totp_enabled: false,
    };
    let all = Factors {
        passkeys: 2,
        has_password: true,
        totp_enabled: true,
    };
    let none = Factors {
        passkeys: 0,
        has_password: false,
        totp_enabled: false,
    };
    assert!(!guards::usable(no_pk, pk_only));
    assert!(!guards::usable(no_pw, pw_only));
    assert!(guards::usable(both, pk_only) && guards::usable(both, pw_only));
    assert!(!guards::usable(both, pw_no_totp));
    assert!(guards::usable(no_pk, all) && guards::usable(no_pw, all));
    // Recovery codes never count: there is no field for them.
    assert!(!guards::usable(both, none));
}

#[test]
fn lockout_ip_keys_share_one_key_per_ipv6_slash_64() {
    let a: std::net::IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let b: std::net::IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let other: std::net::IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(lockout::recovery_keys(a), lockout::recovery_keys(b));
    assert_eq!(
        lockout::password_keys("owner", a),
        lockout::password_keys("owner", b)
    );
    assert_ne!(lockout::recovery_keys(a), lockout::recovery_keys(other));
    let mapped: std::net::IpAddr = "::ffff:192.0.2.9".parse().unwrap();
    assert_eq!(lockout::recovery_keys(mapped), ["rc:ip:192.0.2.9"]);
}
