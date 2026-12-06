//! Failure counting and lockout, keyed by username and by IP.

use std::net::{IpAddr, Ipv6Addr};

use aio_ops_db::sqlx::{self, SqliteConnection};

use crate::AuthError;

pub const MAX_FAILURES: i64 = 5;
pub const WINDOW_S: i64 = 900;
pub const LOCK_S: i64 = 900;

/// One address per client: IPv6 clients collapse to their /64, because a single
/// host can use any address in its prefix, and `::ffff:a.b.c.d` is the IPv4
/// client of a dual-stack socket. The lockout keys and the rate limiter share it.
#[must_use]
pub fn bucket_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        ip @ IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(o))
        }
    }
}

/// The per-address key shared by password and second-factor attempts.
#[must_use]
pub fn ip_key(ip: IpAddr) -> String {
    format!("pw:ip:{}", bucket_ip(ip))
}

/// Keys for a password or second-factor attempt. `folded_username` must already
/// be folded, so every spelling of a name shares one key.
#[must_use]
pub fn password_keys(folded_username: &str, ip: IpAddr) -> Vec<String> {
    vec![format!("pw:user:{folded_username}"), ip_key(ip)]
}

#[must_use]
pub fn recovery_keys(ip: IpAddr) -> Vec<String> {
    vec![format!("rc:ip:{}", bucket_ip(ip))]
}

/// `Locked { until }` (the latest) if any key is locked at `now`.
pub async fn check(db: &mut SqliteConnection, keys: &[String], now: i64) -> Result<(), AuthError> {
    let mut until = None::<i64>;
    for key in keys {
        let locked = sqlx::query_scalar!(
            "SELECT locked_until FROM auth_failures WHERE key = ? AND locked_until > ?",
            key,
            now
        )
        .fetch_optional(&mut *db)
        .await?
        .flatten();
        until = until.max(locked);
    }
    until.map_or(Ok(()), |until| Err(AuthError::Locked { until }))
}

/// Counts one failure on every key. A window that started `WINDOW_S` or more
/// ago restarts at 1; the fifth failure in a window locks the key for `LOCK_S`.
/// Returns `Some(until)` if this call locked a key. One UPSERT per key, so
/// concurrent failures never lose a count.
pub async fn record_failure(
    db: &mut SqliteConnection,
    keys: &[String],
    now: i64,
) -> Result<Option<i64>, AuthError> {
    let lock_until = now + LOCK_S;
    let mut locked = None::<i64>;
    for key in keys {
        let row = sqlx::query!(
            r#"INSERT INTO auth_failures (key, count, window_start, locked_until)
               VALUES (?1, 1, ?2, NULL)
               ON CONFLICT(key) DO UPDATE SET
                 count = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE count + 1 END,
                 window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END,
                 locked_until = CASE
                   WHEN (CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE count + 1 END) >= ?4
                        AND (locked_until IS NULL OR locked_until <= ?2) THEN ?5
                   ELSE locked_until END
               RETURNING count AS "count!: i64", locked_until"#,
            key,
            now,
            WINDOW_S,
            MAX_FAILURES,
            lock_until
        )
        .fetch_one(&mut *db)
        .await?;
        if row.count >= MAX_FAILURES && row.locked_until == Some(lock_until) {
            locked = Some(lock_until);
        }
    }
    Ok(locked)
}

/// Forgets the failures on `keys` (after a successful sign-in).
pub async fn clear(db: &mut SqliteConnection, keys: &[String]) -> Result<(), AuthError> {
    for key in keys {
        sqlx::query!("DELETE FROM auth_failures WHERE key = ?", key)
            .execute(&mut *db)
            .await?;
    }
    Ok(())
}
