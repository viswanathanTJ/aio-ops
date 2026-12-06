use aio_ops_audit::LocalKey;
use aio_ops_auth::{
    AuthError, Role,
    password::{self, Passwords},
    seal,
    totp::{self, TotpSecret},
    users,
};
use aio_ops_db::{open, sqlx::SqlitePool};

async fn pool() -> (tempfile::TempDir, SqlitePool, LocalKey) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let key = LocalKey::load_or_create(&dir.path().join("local.key")).unwrap();
    (dir, pool, key)
}

#[tokio::test]
async fn password_phc_uses_spec_params() {
    let passwords = Passwords::new();
    let phc = passwords.hash("correct horse battery").await.unwrap();
    assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{phc}");
    assert!(
        passwords
            .verify("correct horse battery", &phc)
            .await
            .unwrap()
    );
    assert!(!passwords.verify("wrong horse battery", &phc).await.unwrap());
    passwords.dummy_verify("whatever").await;
}

#[tokio::test]
async fn verify_rejects_garbage_phc() {
    let err = Passwords::new().verify("x", "not-a-phc").await.unwrap_err();
    assert!(matches!(err, AuthError::Crypto(_)));
}

#[test]
fn password_validate_bounds() {
    let short = password::validate(&"a".repeat(11)).unwrap_err();
    assert!(matches!(short, AuthError::Validation(m) if m == "Use at least 12 characters."));
    assert!(password::validate(&"a".repeat(12)).is_ok());
    assert!(password::validate(&"a".repeat(256)).is_ok());
    let long = password::validate(&"a".repeat(257)).unwrap_err();
    assert!(matches!(long, AuthError::Validation(m) if m == "Use at most 256 characters."));
    // Characters, not bytes.
    assert!(password::validate(&"é".repeat(12)).is_ok());
}

#[test]
fn seal_roundtrip_and_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let key = LocalKey::load_or_create(&dir.path().join("local.key")).unwrap();
    let sealed = seal::seal(&key, b"user-1", b"seed bytes");
    assert!(!sealed.windows(10).any(|w| w == b"seed bytes"));
    let opened = seal::open(&key, b"user-1", &sealed).unwrap();
    assert_eq!(&opened[..], b"seed bytes");

    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(matches!(
        seal::open(&key, b"user-1", &flipped),
        Err(AuthError::Crypto(_))
    ));
    assert!(matches!(
        seal::open(&key, b"user-2", &sealed),
        Err(AuthError::Crypto(_))
    ));
    assert!(matches!(
        seal::open(&key, b"user-1", &sealed[..5]),
        Err(AuthError::Crypto(_))
    ));
}

#[test]
fn totp_rfc6238_vectors() {
    let secret = TotpSecret::from_bytes(b"12345678901234567890".to_vec());
    assert_eq!(
        totp::verify_code(&secret, "287082", 59, None),
        Some(59 / 30)
    );
    assert_eq!(
        totp::verify_code(&secret, "081804", 1_111_111_109, None),
        Some(1_111_111_109 / 30)
    );
    assert_eq!(totp::verify_code(&secret, "000000", 59, None), None);
    assert_eq!(totp::verify_code(&secret, "not a code", 59, None), None);
}

fn code_for_step(secret: &TotpSecret, step: i64) -> String {
    totp::code_at(secret, step * 30)
}

#[test]
fn totp_skew_and_replay() {
    let secret = TotpSecret::generate();
    let s: i64 = 1_000_000;
    let now = s * 30;
    assert_eq!(
        totp::verify_code(&secret, &code_for_step(&secret, s - 1), now, None),
        Some(s - 1)
    );
    assert_eq!(
        totp::verify_code(&secret, &code_for_step(&secret, s + 1), now, None),
        Some(s + 1)
    );
    assert_eq!(
        totp::verify_code(&secret, &code_for_step(&secret, s - 2), now, None),
        None
    );
    assert_eq!(
        totp::verify_code(&secret, &code_for_step(&secret, s), now, Some(s)),
        None
    );
    assert_eq!(
        totp::verify_code(&secret, &code_for_step(&secret, s - 1), now, Some(s)),
        None
    );
    assert_eq!(
        totp::verify_code(&secret, &code_for_step(&secret, s), now, Some(s - 1)),
        Some(s)
    );
}

#[tokio::test]
async fn totp_seed_not_stored_plain() {
    let (_d, pool, key) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let user = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    let secret = TotpSecret::from_bytes(b"12345678901234567890".to_vec());
    users::set_totp(&mut c, &key, &user.id, &secret)
        .await
        .unwrap();

    let blob: Vec<u8> =
        aio_ops_db::sqlx::query_scalar("SELECT totp_secret FROM users WHERE id = ?")
            .bind(&user.id)
            .fetch_one(&mut *c)
            .await
            .unwrap();
    assert!(!blob.windows(20).any(|w| w == b"12345678901234567890"));
    let back = users::totp_secret(&mut c, &key, &user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.base32(), secret.base32());
    assert!(
        users::by_id(&mut c, &user.id)
            .await
            .unwrap()
            .unwrap()
            .totp_enabled
    );

    // A new seed resets the replay guard.
    assert!(users::record_totp_step(&mut c, &user.id, 7).await.unwrap());
    users::set_totp(&mut c, &key, &user.id, &secret)
        .await
        .unwrap();
    let u = users::by_id(&mut c, &user.id).await.unwrap().unwrap();
    assert_eq!(u.totp_last_step, None);

    users::clear_totp_and_password(&mut c, &user.id)
        .await
        .unwrap();
    assert!(
        users::totp_secret(&mut c, &key, &user.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn password_hash_roundtrip_and_clear() {
    let (_d, pool, _key) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let user = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    assert_eq!(users::password_hash(&mut c, &user.id).await.unwrap(), None);
    users::set_password_hash(&mut c, &user.id, Some("phc"))
        .await
        .unwrap();
    assert_eq!(
        users::password_hash(&mut c, &user.id).await.unwrap(),
        Some("phc".to_owned())
    );
    users::clear_totp_and_password(&mut c, &user.id)
        .await
        .unwrap();
    assert_eq!(users::password_hash(&mut c, &user.id).await.unwrap(), None);
    assert!(matches!(
        users::set_password_hash(&mut c, "missing", Some("x")).await,
        Err(AuthError::NotFound)
    ));
}

#[tokio::test]
async fn record_totp_step_single_use() {
    let (_d, pool, _key) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let user = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    let s = 1_000;
    assert!(users::record_totp_step(&mut c, &user.id, s).await.unwrap());
    assert!(!users::record_totp_step(&mut c, &user.id, s).await.unwrap());
    assert!(
        !users::record_totp_step(&mut c, &user.id, s - 1)
            .await
            .unwrap()
    );
    assert!(
        users::record_totp_step(&mut c, &user.id, s + 1)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn concurrent_record_totp_step_one_wins() {
    let (_d, pool, _key) = pool().await;
    let user = {
        let mut c = pool.acquire().await.unwrap();
        users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
            .await
            .unwrap()
    };
    let mut a = pool.acquire().await.unwrap();
    let mut b = pool.acquire().await.unwrap();
    let (ra, rb) = tokio::join!(
        users::record_totp_step(&mut a, &user.id, 42),
        users::record_totp_step(&mut b, &user.id, 42),
    );
    let wins = [ra.unwrap(), rb.unwrap()].iter().filter(|w| **w).count();
    assert_eq!(wins, 1);
}

#[test]
fn qr_svg_is_csp_safe() {
    let uri = format!("otpauth://totp/AIO%20Ops:owner?secret={}", "A".repeat(80));
    assert!(uri.len() >= 100);
    let svg = totp::qr_svg(&uri);
    assert!(svg.starts_with("<svg"), "{svg}");
    assert!(!svg.contains("style"));
    assert!(!svg.contains("<script"));
    assert!(svg.contains("fill="));
    assert!(svg.len() < 20 * 1024, "{}", svg.len());
}

#[test]
fn otpauth_uri_format() {
    let secret = TotpSecret::from_bytes(b"12345678901234567890".to_vec());
    assert_eq!(secret.base32(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(
        secret.otpauth_uri("owner"),
        "otpauth://totp/AIO%20Ops:owner?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
         &issuer=AIO%20Ops&algorithm=SHA1&digits=6&period=30"
    );
    assert_eq!(TotpSecret::generate().base32().len(), 32);
}
