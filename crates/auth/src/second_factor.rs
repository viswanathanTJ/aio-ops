//! The password and TOTP checks shared by sign-in, sudo, the account page and
//! setup. Both count failures against the same lockout keys.

use std::net::IpAddr;

use aio_ops_audit::LocalKey;
use aio_ops_db::sqlx::SqlitePool;

use crate::{
    AuthError, User, lockout,
    password::Passwords,
    recovery, totp,
    users::{self, fold_username},
};

/// Counts a failed attempt on `keys` and returns the error it earns: `Locked`
/// if this failure tripped a lock, else `Mismatch`. A database fault is that
/// fault's error instead.
async fn fail(pool: &SqlitePool, keys: &[String], now: i64) -> AuthError {
    let counted = async {
        let mut c = pool.acquire().await?;
        lockout::record_failure(&mut c, keys, now).await
    }
    .await;
    match counted {
        Ok(Some(until)) => AuthError::Locked { until },
        Ok(None) => AuthError::Mismatch,
        Err(e) => e,
    }
}

/// The lockout keys a password attempt for `raw_username` counts against: the
/// user and IP keys, or the IP key alone when the name cannot be a username.
#[must_use]
pub fn attempt_keys(raw_username: &str, ip: IpAddr) -> Vec<String> {
    match fold_username(raw_username) {
        Ok(name) => lockout::password_keys(&name, ip),
        Err(_) => vec![lockout::ip_key(ip)],
    }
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
    let keys = attempt_keys(raw_username, ip);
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
        return Err(fail(pool, &keys, now).await);
    };
    if passwords.verify(password, &hash).await? {
        Ok(user)
    } else {
        Err(fail(pool, &keys, now).await)
    }
}

/// Checks a TOTP code for `user_id` and spends its step.
///
/// The address's lock is checked before the user is looked up. A missing or
/// disabled user counts against the IP key alone; every other failure counts
/// against the user and IP keys. A missing or disabled user, no enrolled seed,
/// a wrong code, a replayed code and losing the race to a concurrent use of the
/// same code are all `Mismatch` (or `Locked` on the failure that trips the lock).
pub async fn verify_totp(
    pool: &SqlitePool,
    key: &LocalKey,
    user_id: &str,
    code: &str,
    ip: IpAddr,
    now: i64,
) -> Result<(), AuthError> {
    let ip_keys = [lockout::ip_key(ip)];
    let mut c = pool.acquire().await?;
    lockout::check(&mut c, &ip_keys, now).await?;
    let user = match users::by_id(&mut c, user_id).await? {
        Some(u) if u.disabled_at.is_none() => u,
        _ => {
            drop(c);
            return Err(fail(pool, &ip_keys, now).await);
        }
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
    Err(fail(pool, &keys, now).await)
}

/// Whether `candidate`, the user a caller resolved from a ticket or a username
/// (`None` if there was none), may spend a recovery code at all. A caller with
/// no usable candidate skips the write transaction and goes straight to
/// [`recovery_failed`].
#[must_use]
pub fn recovery_candidate(candidate: Option<User>) -> Option<User> {
    candidate.filter(|u| u.disabled_at.is_none())
}

/// Spends `code` for `user` on `db` (a [`recovery_candidate`]) and says whether
/// it was right and unused. The caller signs the user in in the same
/// transaction. It neither checks nor counts lockouts: run `lockout::check`
/// first, and on `false` roll back and call [`recovery_failed`].
///
/// Failures count against the IP's recovery key only: a locked-out account must
/// stay recoverable from another address. A wrong or used code is `Mismatch`
/// (or `Locked` on the failure that trips the lock).
pub async fn spend_recovery_in(
    db: &mut aio_ops_db::sqlx::SqliteConnection,
    key: &LocalKey,
    user: &User,
    code: &str,
    now: i64,
) -> Result<bool, AuthError> {
    recovery::consume(db, key, &user.id, code, now).await
}

/// Counts a failed recovery attempt from `ip` and returns the error it earns:
/// `Locked` if this failure tripped the lock, else `Mismatch`.
pub async fn recovery_failed(pool: &SqlitePool, ip: IpAddr, now: i64) -> AuthError {
    fail(pool, &lockout::recovery_keys(ip), now).await
}

/// Forgets the username's failures after a full sign-in.
pub async fn clear_user_lock(
    db: &mut aio_ops_db::sqlx::SqliteConnection,
    folded_username: &str,
) -> Result<(), AuthError> {
    let key = format!("pw:user:{folded_username}");
    lockout::clear(db, &[key]).await
}
