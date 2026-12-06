//! The password and TOTP checks shared by sign-in, sudo, the account page and
//! setup. Both count failures against the same lockout keys.

use std::net::IpAddr;

use aio_ops_audit::LocalKey;
use aio_ops_db::sqlx::SqlitePool;

use crate::{
    AuthError, User, lockout,
    password::Passwords,
    totp,
    users::{self, fold_username},
};

/// The error for a failed attempt: `Locked` if this failure tripped a lock.
async fn fail(
    pool: &SqlitePool,
    keys: &[String],
    now: i64,
) -> Result<std::convert::Infallible, AuthError> {
    let mut c = pool.acquire().await?;
    Err(match lockout::record_failure(&mut c, keys, now).await? {
        Some(until) => AuthError::Locked { until },
        None => AuthError::Mismatch,
    })
}

/// Checks a username and password.
///
/// An invalid name, an unknown or disabled user and a user with no password all
/// spend one Argon2 verification and then fail like a wrong password. Failures
/// count against the user and IP keys (the IP key alone for an invalid name).
/// Success does not clear the keys: the caller still needs a second factor.
pub async fn verify_password(
    pool: &SqlitePool,
    passwords: &Passwords,
    raw_username: &str,
    password: &str,
    ip: IpAddr,
    now: i64,
) -> Result<User, AuthError> {
    let folded = fold_username(raw_username).ok();
    let keys = match &folded {
        Some(name) => lockout::password_keys(name, ip),
        None => lockout::password_keys("", ip).split_off(1),
    };
    let mut c = pool.acquire().await?;
    lockout::check(&mut c, &keys, now).await?;
    let user = match &folded {
        Some(name) => users::by_username(&mut c, name).await?,
        None => None,
    };
    let hash = match &user {
        Some(u) if u.disabled_at.is_none() => users::password_hash(&mut c, &u.id).await?,
        _ => None,
    };
    drop(c);
    let (Some(user), Some(hash)) = (user, hash) else {
        passwords.dummy_verify(password).await;
        return fail(pool, &keys, now).await.map(|never| match never {});
    };
    if passwords.verify(password, &hash).await? {
        Ok(user)
    } else {
        fail(pool, &keys, now).await.map(|never| match never {})
    }
}

/// Checks a TOTP code for `user_id` and spends its step.
///
/// A missing or disabled user, no enrolled seed, a wrong code, a replayed code
/// and losing the race to a concurrent use of the same code are all `Mismatch`
/// (or `Locked` on the failure that trips the lock).
pub async fn verify_totp(
    pool: &SqlitePool,
    key: &LocalKey,
    user_id: &str,
    code: &str,
    ip: IpAddr,
    now: i64,
) -> Result<(), AuthError> {
    let mut c = pool.acquire().await?;
    let user = match users::by_id(&mut c, user_id).await? {
        Some(u) if u.disabled_at.is_none() => u,
        _ => return Err(AuthError::Mismatch),
    };
    let keys = lockout::password_keys(&user.username, ip);
    lockout::check(&mut c, &keys, now).await?;
    let secret = users::totp_secret(&mut c, key, user_id).await?;
    let step = secret.and_then(|s| totp::verify_code(&s, code, now, user.totp_last_step));
    if let Some(step) = step
        && users::record_totp_step(&mut c, user_id, step).await?
    {
        return Ok(());
    }
    drop(c);
    fail(pool, &keys, now).await.map(|never| match never {})
}

/// Forgets the username's failures after a full sign-in.
pub async fn clear_user_lock(
    db: &mut aio_ops_db::sqlx::SqliteConnection,
    folded_username: &str,
) -> Result<(), AuthError> {
    let key = format!("pw:user:{folded_username}");
    lockout::clear(db, &[key]).await
}
