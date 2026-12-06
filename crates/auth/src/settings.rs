//! Sign-in method and allowlist-scope settings, stored as JSON in `settings`.

use aio_ops_db::sqlx::{self, SqliteConnection};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::AuthError;

const METHODS_KEY: &str = "auth.methods";
const SCOPE_KEY: &str = "allowlist.scope";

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

async fn get<T: DeserializeOwned + Default>(
    db: &mut SqliteConnection,
    key: &str,
) -> Result<T, AuthError> {
    let raw = sqlx::query_scalar!("SELECT value FROM settings WHERE key = ?", key)
        .fetch_optional(db)
        .await?;
    raw.map_or_else(
        || Ok(T::default()),
        |raw| serde_json::from_str(&raw).map_err(|e| decode_fault(key, &e)),
    )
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

pub async fn set_allowlist_scope(
    db: &mut SqliteConnection,
    s: AllowlistScope,
) -> Result<(), AuthError> {
    set(db, SCOPE_KEY, &s).await
}
