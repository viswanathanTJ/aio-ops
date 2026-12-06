//! Users: roles, username rules and the repository functions.

use std::str::FromStr;

use aio_ops_db::sqlx::{self, SqliteConnection};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use uuid::Uuid;

use crate::AuthError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Operator,
    Viewer,
}

impl Role {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }
}

impl FromStr for Role {
    type Err = AuthError;

    fn from_str(s: &str) -> Result<Self, AuthError> {
        match s {
            "owner" => Ok(Self::Owner),
            "operator" => Ok(Self::Operator),
            "viewer" => Ok(Self::Viewer),
            _ => Err(AuthError::Validation(format!("unknown role {s:?}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub role: Role,
    pub has_password: bool,
    pub totp_enabled: bool,
    pub totp_last_step: Option<i64>,
    pub created_at: i64,
    pub disabled_at: Option<i64>,
}

const USERNAME_RULE: &str =
    "Use 2–32 letters, digits, dots, dashes or underscores, starting with a letter or digit.";

/// Trims and lowercases `raw`, then checks `^[a-z0-9][a-z0-9._-]{1,31}$`.
pub fn fold_username(raw: &str) -> Result<String, AuthError> {
    let name = raw.trim().to_ascii_lowercase();
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
    // ASCII-only, so the byte length is the character count.
    if first_ok && rest_ok && (2..=32).contains(&name.len()) {
        Ok(name)
    } else {
        Err(AuthError::Validation(USERNAME_RULE.to_owned()))
    }
}

/// The WebAuthn user handle: the ULID's 16 bytes as a UUID.
///
/// An `id` that is not a ULID is a `Validation` error.
pub fn user_handle(id: &str) -> Result<Uuid, AuthError> {
    Ulid::from_string(id)
        .map(Uuid::from)
        .map_err(|_| AuthError::Validation(format!("{id:?} is not a user id")))
}

#[must_use]
pub fn id_from_handle(h: Uuid) -> String {
    Ulid::from(h).to_string()
}

struct Row {
    id: String,
    username: String,
    email: Option<String>,
    display_name: String,
    role: String,
    has_password: bool,
    totp_enabled: bool,
    totp_last_step: Option<i64>,
    created_at: i64,
    disabled_at: Option<i64>,
}

impl TryFrom<Row> for User {
    type Error = AuthError;

    fn try_from(r: Row) -> Result<Self, AuthError> {
        Ok(Self {
            id: r.id,
            username: r.username,
            email: r.email,
            display_name: r.display_name,
            role: r.role.parse().map_err(|_| {
                AuthError::Db(sqlx::Error::Decode(
                    format!("users.role holds {:?}", r.role).into(),
                ))
            })?,
            has_password: r.has_password,
            totp_enabled: r.totp_enabled,
            totp_last_step: r.totp_last_step,
            created_at: r.created_at,
            disabled_at: r.disabled_at,
        })
    }
}

fn taken(e: sqlx::Error) -> AuthError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            AuthError::Conflict("That username is taken.".to_owned())
        }
        _ => AuthError::Db(e),
    }
}

/// Inserts a user with no credentials. A duplicate username (after folding) is a `Conflict`.
pub async fn create(
    db: &mut SqliteConnection,
    username: &str,
    display_name: &str,
    email: Option<&str>,
    role: Role,
    now: i64,
) -> Result<User, AuthError> {
    let username = fold_username(username)?;
    let id = Ulid::generate().to_string();
    let role = role.as_str();
    sqlx::query!(
        "INSERT INTO users (id, username, email, display_name, role, created_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
        id,
        username,
        email,
        display_name,
        role,
        now,
    )
    .execute(&mut *db)
    .await
    .map_err(taken)?;
    by_id(db, &id).await?.ok_or(AuthError::NotFound)
}

// Keep this column list in sync with the other user SELECTs below; `Row` and
// `make sqlx-prepare` (the macros are checked at compile time) catch drift.
pub async fn by_id(db: &mut SqliteConnection, id: &str) -> Result<Option<User>, AuthError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", username, email, display_name, role,
                  password_hash IS NOT NULL AS "has_password!: bool",
                  totp_secret IS NOT NULL AS "totp_enabled!: bool",
                  totp_last_step, created_at, disabled_at
           FROM users WHERE id = ?"#,
        id
    )
    .fetch_optional(db)
    .await?
    .map(User::try_from)
    .transpose()
}

// Keep this column list in sync with the other user SELECTs below; `Row` and
// `make sqlx-prepare` (the macros are checked at compile time) catch drift.
/// Looks `raw` up after folding; a name that cannot be a username finds nothing.
pub async fn by_username(db: &mut SqliteConnection, raw: &str) -> Result<Option<User>, AuthError> {
    let Ok(username) = fold_username(raw) else {
        return Ok(None);
    };
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", username, email, display_name, role,
                  password_hash IS NOT NULL AS "has_password!: bool",
                  totp_secret IS NOT NULL AS "totp_enabled!: bool",
                  totp_last_step, created_at, disabled_at
           FROM users WHERE username = ?"#,
        username
    )
    .fetch_optional(db)
    .await?
    .map(User::try_from)
    .transpose()
}

/// Rewrites a user's username, display name and email (setup step 1).
pub async fn set_profile(
    db: &mut SqliteConnection,
    id: &str,
    username: &str,
    display_name: &str,
    email: Option<&str>,
) -> Result<User, AuthError> {
    let username = fold_username(username)?;
    let updated = sqlx::query!(
        "UPDATE users SET username = ?, display_name = ?, email = ? WHERE id = ?",
        username,
        display_name,
        email,
        id,
    )
    .execute(&mut *db)
    .await
    .map_err(taken)?
    .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    by_id(db, id).await?.ok_or(AuthError::NotFound)
}

// Keep this column list in sync with the other user SELECTs below; `Row` and
// `make sqlx-prepare` (the macros are checked at compile time) catch drift.
pub async fn list(db: &mut SqliteConnection) -> Result<Vec<User>, AuthError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", username, email, display_name, role,
                  password_hash IS NOT NULL AS "has_password!: bool",
                  totp_secret IS NOT NULL AS "totp_enabled!: bool",
                  totp_last_step, created_at, disabled_at
           FROM users ORDER BY created_at, id"#
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .map(User::try_from)
    .collect()
}
