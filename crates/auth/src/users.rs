//! Users: roles, username rules and the repository functions.

use std::collections::HashMap;
use std::str::FromStr;

use aio_ops_audit::LocalKey;
use aio_ops_db::sqlx::{self, SqliteConnection};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use uuid::Uuid;

use crate::{AuthError, seal, totp::TotpSecret};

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

/// Names no person may take: the audit log uses them for actor kinds, so a user
/// called one would read as the system, the CLI or an anonymous caller.
const RESERVED_USERNAMES: [&str; 3] = ["system", "cli", "anonymous"];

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

pub(crate) struct Row {
    pub(crate) id: String,
    pub(crate) username: String,
    pub(crate) email: Option<String>,
    pub(crate) display_name: String,
    pub(crate) role: String,
    pub(crate) has_password: bool,
    pub(crate) totp_enabled: bool,
    pub(crate) totp_last_step: Option<i64>,
    pub(crate) created_at: i64,
    pub(crate) disabled_at: Option<i64>,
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
    insert(db, username, display_name, email, role, now, None).await
}

/// [`create`] for a user who may not sign in yet (`disabled_at = now`): an
/// invitee who has claimed an invite but not finished enrolling.
pub async fn create_disabled(
    db: &mut SqliteConnection,
    username: &str,
    display_name: &str,
    email: Option<&str>,
    role: Role,
    now: i64,
) -> Result<User, AuthError> {
    insert(db, username, display_name, email, role, now, Some(now)).await
}

async fn insert(
    db: &mut SqliteConnection,
    username: &str,
    display_name: &str,
    email: Option<&str>,
    role: Role,
    now: i64,
    disabled_at: Option<i64>,
) -> Result<User, AuthError> {
    let username = fold_username(username)?;
    if RESERVED_USERNAMES.contains(&username.as_str()) {
        return Err(AuthError::Validation(
            "That username is reserved. Choose another.".to_owned(),
        ));
    }
    let id = Ulid::generate().to_string();
    let role = role.as_str();
    sqlx::query!(
        "INSERT INTO users (id, username, email, display_name, role, created_at, disabled_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        id,
        username,
        email,
        display_name,
        role,
        now,
        disabled_at,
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

/// Usernames for the user ids in `ids`, as id → username. Ids that name no
/// user (an id that is not a user's, or a removed account) are absent.
pub async fn names_by_ids(
    db: &mut SqliteConnection,
    ids: &[String],
) -> Result<HashMap<String, String>, AuthError> {
    let mut names = HashMap::new();
    // Well under SQLite's bound-variable limit per statement.
    for chunk in ids.chunks(500) {
        let mut q =
            sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT id, username FROM users WHERE id IN (");
        let mut sep = q.separated(", ");
        for id in chunk {
            sep.push_bind(id.as_str());
        }
        q.push(")");
        let rows: Vec<(String, String)> = q.build_query_as().fetch_all(&mut *db).await?;
        names.extend(rows);
    }
    Ok(names)
}

/// Sets or clears (`None`) the stored password hash.
pub async fn set_password_hash(
    db: &mut SqliteConnection,
    id: &str,
    phc: Option<&str>,
) -> Result<(), AuthError> {
    let updated = sqlx::query!("UPDATE users SET password_hash = ? WHERE id = ?", phc, id)
        .execute(db)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

pub async fn password_hash(
    db: &mut SqliteConnection,
    id: &str,
) -> Result<Option<String>, AuthError> {
    let hash = sqlx::query_scalar!("SELECT password_hash FROM users WHERE id = ?", id)
        .fetch_optional(db)
        .await?;
    Ok(hash.flatten())
}

/// Stores `secret` sealed to the user's id and restarts the replay guard.
pub async fn set_totp(
    db: &mut SqliteConnection,
    key: &LocalKey,
    id: &str,
    secret: &TotpSecret,
) -> Result<(), AuthError> {
    let sealed = seal::seal(key, id.as_bytes(), secret.as_bytes());
    let updated = sqlx::query!(
        "UPDATE users SET totp_secret = ?, totp_last_step = NULL WHERE id = ?",
        sealed,
        id
    )
    .execute(db)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

pub async fn totp_secret(
    db: &mut SqliteConnection,
    key: &LocalKey,
    id: &str,
) -> Result<Option<TotpSecret>, AuthError> {
    let sealed = sqlx::query_scalar!("SELECT totp_secret FROM users WHERE id = ?", id)
        .fetch_optional(db)
        .await?
        .flatten();
    sealed
        .map(|blob| {
            seal::open(key, id.as_bytes(), &blob).map(|p| TotpSecret::from_bytes(p.to_vec()))
        })
        .transpose()
}

/// Marks `step` as used. The only writer of `totp_last_step`: the conditional
/// UPDATE lets exactly one of two concurrent uses of a step win, so a code
/// cannot be replayed. `false` means the step (or a later one) was already used.
pub async fn record_totp_step(
    db: &mut SqliteConnection,
    id: &str,
    step: i64,
) -> Result<bool, AuthError> {
    let updated = sqlx::query!(
        "UPDATE users SET totp_last_step = ?1 \
         WHERE id = ?2 AND (totp_last_step IS NULL OR totp_last_step < ?1)",
        step,
        id
    )
    .execute(db)
    .await?
    .rows_affected();
    Ok(updated == 1)
}

/// Removes the password hash and the TOTP seed together (account recovery).
pub async fn clear_totp_and_password(db: &mut SqliteConnection, id: &str) -> Result<(), AuthError> {
    let updated = sqlx::query!(
        "UPDATE users SET password_hash = NULL, totp_secret = NULL, totp_last_step = NULL \
         WHERE id = ?",
        id
    )
    .execute(db)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

/// Sets a user's role. A missing user is `NotFound`. The last-owner guard
/// lives in `user_admin`, which calls this inside its transaction.
pub async fn set_role(db: &mut SqliteConnection, id: &str, role: Role) -> Result<(), AuthError> {
    let role = role.as_str();
    let updated = sqlx::query!("UPDATE users SET role = ? WHERE id = ?", role, id)
        .execute(db)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

/// Disables (`Some(at)`) or enables (`None`) a user. Does not touch sessions.
pub async fn set_disabled(
    db: &mut SqliteConnection,
    id: &str,
    at: Option<i64>,
) -> Result<(), AuthError> {
    let updated = sqlx::query!("UPDATE users SET disabled_at = ? WHERE id = ?", at, id)
        .execute(db)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

/// Deletes the user; passkeys, sessions and invites cascade. `false` if missing.
pub async fn delete(db: &mut SqliteConnection, id: &str) -> Result<bool, AuthError> {
    Ok(sqlx::query!("DELETE FROM users WHERE id = ?", id)
        .execute(db)
        .await?
        .rows_affected()
        == 1)
}

/// How many owners can sign in (not disabled).
pub async fn enabled_owner_count(db: &mut SqliteConnection) -> Result<i64, AuthError> {
    Ok(sqlx::query_scalar!(
        "SELECT COUNT(*) FROM users WHERE role = 'owner' AND disabled_at IS NULL"
    )
    .fetch_one(db)
    .await?)
}
