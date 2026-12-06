//! Sign-in method and allowlist-scope settings, stored as JSON in `settings`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use aio_ops_db::sqlx::{self, SqliteConnection};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::AuthError;

const METHODS_KEY: &str = "auth.methods";
pub(crate) const SCOPE_KEY: &str = "allowlist.scope";
const RETENTION_KEY: &str = "audit_retention_days";
const DEFAULT_RETENTION_DAYS: i64 = 365;
/// The longest retention honoured (about 100 years). Past it the cutoff date
/// would leave the calendar range, so a larger value is clamped to this.
pub const MAX_RETENTION_DAYS: i64 = 36_500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMethods {
    pub passkey: bool,
    pub password_totp: bool,
}

impl Default for AuthMethods {
    fn default() -> Self {
        Self {
            passkey: true,
            password_totp: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistScope {
    /// The allowlist guards the whole panel.
    #[default]
    Panel,
    /// The allowlist guards only sensitive actions.
    SensitiveOnly,
}

fn decode_fault(key: &str, e: &serde_json::Error) -> AuthError {
    AuthError::Db(sqlx::Error::Decode(
        format!("settings.{key} is not valid: {e}").into(),
    ))
}

/// The last bad value warned about, per key. Settings are read on every
/// request, so a bad value is logged once, and again only when it changes.
static WARNED: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// Whether `raw` is a new bad value for `key` (and so worth a warning).
fn first_report(key: &str, raw: &str) -> bool {
    let mut warned = WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if warned.get(key).is_some_and(|last| last == raw) {
        return false;
    }
    warned.insert(key.to_owned(), raw.to_owned());
    true
}

/// A stored JSON value, or the default when the key was never set or holds
/// something unreadable. A bad value is logged (once) and never locks the
/// panel out: the defaults are the anti-lockout (both methods) and strictest
/// (whole-panel allowlist) choices.
fn decode<T: DeserializeOwned + Default>(key: &str, raw: Option<&str>) -> T {
    raw.map_or_else(T::default, |raw| {
        serde_json::from_str(raw).unwrap_or_else(|e| {
            if first_report(key, raw) {
                tracing::warn!(key, error = %e, "unreadable setting, using the default");
            }
            T::default()
        })
    })
}

async fn get<T: DeserializeOwned + Default>(
    db: &mut SqliteConnection,
    key: &str,
) -> Result<T, AuthError> {
    let raw = sqlx::query_scalar!("SELECT value FROM settings WHERE key = ?", key)
        .fetch_optional(db)
        .await?;
    Ok(decode(key, raw.as_deref()))
}

async fn set<T: Serialize>(
    db: &mut SqliteConnection,
    key: &str,
    value: &T,
) -> Result<(), AuthError> {
    let json = serde_json::to_string(value).map_err(|e| decode_fault(key, &e))?;
    sqlx::query!(
        "INSERT INTO settings (key, value) VALUES (?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        key,
        json
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn auth_methods(db: &mut SqliteConnection) -> Result<AuthMethods, AuthError> {
    get(db, METHODS_KEY).await
}

pub async fn set_auth_methods(db: &mut SqliteConnection, m: AuthMethods) -> Result<(), AuthError> {
    set(db, METHODS_KEY, &m).await
}

pub async fn allowlist_scope(db: &mut SqliteConnection) -> Result<AllowlistScope, AuthError> {
    get(db, SCOPE_KEY).await
}

/// The scope from its stored JSON; `None` (never set) is the default.
pub(crate) fn decode_scope(raw: Option<&str>) -> AllowlistScope {
    decode(SCOPE_KEY, raw)
}

pub async fn set_allowlist_scope(
    db: &mut SqliteConnection,
    s: AllowlistScope,
) -> Result<(), AuthError> {
    set(db, SCOPE_KEY, &s).await
}

/// How many days of audit rows to keep. Missing, malformed or below 1 reads as
/// 365; a whole number above [`MAX_RETENTION_DAYS`] is clamped to it, so a
/// bad value can never make the daily job delete more than the owner asked
/// for, or fail.
pub async fn audit_retention_days(db: &mut SqliteConnection) -> Result<i64, AuthError> {
    let raw = sqlx::query_scalar!("SELECT value FROM settings WHERE key = ?", RETENTION_KEY)
        .fetch_optional(db)
        .await?;
    let Some(raw) = raw else {
        return Ok(DEFAULT_RETENTION_DAYS);
    };
    match serde_json::from_str::<serde_json::Number>(&raw)
        .ok()
        .and_then(retention_of)
    {
        Some(days) => Ok(days),
        None => {
            if first_report(RETENTION_KEY, &raw) {
                tracing::warn!(
                    key = RETENTION_KEY,
                    max = MAX_RETENTION_DAYS,
                    "retention must be a whole number of days from 1 to the max, using 365"
                );
            }
            Ok(DEFAULT_RETENTION_DAYS)
        }
    }
}

/// The days a stored number means: itself within 1..=max, the max above it,
/// nothing for anything below 1 or not a whole number.
fn retention_of(n: serde_json::Number) -> Option<i64> {
    if let Some(days) = n.as_i64() {
        return (days >= 1).then_some(days.min(MAX_RETENTION_DAYS));
    }
    if n.is_u64() {
        return Some(MAX_RETENTION_DAYS);
    }
    // Beyond the 64-bit range serde reads a float; only a huge whole number counts.
    let f = n.as_f64()?;
    (f.is_finite() && f.fract() == 0.0 && f > MAX_RETENTION_DAYS as f64)
        .then_some(MAX_RETENTION_DAYS)
}

pub async fn set_audit_retention_days(
    db: &mut SqliteConnection,
    days: i64,
) -> Result<(), AuthError> {
    set(db, RETENTION_KEY, &days).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn conn() -> (tempfile::TempDir, aio_ops_db::sqlx::SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        (dir, pool)
    }

    async fn put_raw(db: &mut SqliteConnection, raw: &str) {
        sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)")
            .bind(RETENTION_KEY)
            .bind(raw.to_owned())
            .execute(db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn malformed_methods_value_falls_back_with_warning() {
        let (_d, pool) = conn().await;
        let mut c = pool.acquire().await.unwrap();
        for raw in ["not json", "{\"passkey\": 3}", "[]", "null"] {
            sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)")
                .bind(METHODS_KEY)
                .bind(raw.to_owned())
                .execute(&mut *c)
                .await
                .unwrap();
            assert_eq!(
                auth_methods(&mut c).await.unwrap(),
                AuthMethods::default(),
                "{raw}"
            );
        }
        set_auth_methods(
            &mut c,
            AuthMethods {
                passkey: false,
                password_totp: true,
            },
        )
        .await
        .unwrap();
        assert!(!auth_methods(&mut c).await.unwrap().passkey);
    }

    #[tokio::test]
    async fn retention_days_default_and_malformed() {
        let (_d, pool) = conn().await;
        let mut c = pool.acquire().await.unwrap();
        assert_eq!(audit_retention_days(&mut c).await.unwrap(), 365);
        for raw in ["0", "-5", "\"abc\"", "not json", "1.5", "null"] {
            put_raw(&mut c, raw).await;
            assert_eq!(audit_retention_days(&mut c).await.unwrap(), 365, "{raw}");
        }
        set_audit_retention_days(&mut c, 30).await.unwrap();
        assert_eq!(audit_retention_days(&mut c).await.unwrap(), 30);
    }

    #[tokio::test]
    async fn retention_days_out_of_range_reads_as_default() {
        let (_d, pool) = conn().await;
        let mut c = pool.acquire().await.unwrap();
        for raw in ["36501", "99999999", &(i64::MAX - 1).to_string(), "1e30"] {
            put_raw(&mut c, raw).await;
            assert_eq!(
                audit_retention_days(&mut c).await.unwrap(),
                MAX_RETENTION_DAYS,
                "{raw}"
            );
        }
        put_raw(&mut c, "-1e30").await;
        assert_eq!(audit_retention_days(&mut c).await.unwrap(), 365);
        set_audit_retention_days(&mut c, MAX_RETENTION_DAYS)
            .await
            .unwrap();
        assert_eq!(
            audit_retention_days(&mut c).await.unwrap(),
            MAX_RETENTION_DAYS
        );
    }

    #[test]
    fn a_bad_value_is_reported_once_until_it_changes() {
        // Keys unique to this test: the record is process-wide.
        assert!(first_report("test.once", "bad"));
        assert!(!first_report("test.once", "bad"));
        assert!(first_report("test.once", "worse"));
        assert!(first_report("test.once", "bad"));
        assert!(first_report("test.other", "bad"));
    }
}
