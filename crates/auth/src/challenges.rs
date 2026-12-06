//! Short-lived server-side state for multi-step ceremonies.
//!
//! Two flavours share the table. By-id rows (WebAuthn and enrolment state) are
//! addressed by a ULID that is not a credential on its own. Secret rows hold a
//! bearer ticket: the caller gets a random token and the row id is the hex of
//! its SHA-256, so a database read does not yield a usable ticket.

use aio_ops_db::sqlx::{self, SqliteConnection};
use serde_json::Value;
use ulid::Ulid;

use crate::{
    AuthError,
    token::{hash_token, new_token},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    PasskeyRegister,
    PasskeyAuth,
    PasskeyDiscover,
    PasskeyReauth,
    PasswordOk,
    TotpEnrol,
}

impl ChallengeKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PasskeyRegister => "passkey_register",
            Self::PasskeyAuth => "passkey_auth",
            Self::PasskeyDiscover => "passkey_discover",
            Self::PasskeyReauth => "passkey_reauth",
            Self::PasswordOk => "password_ok",
            Self::TotpEnrol => "totp_enrol",
        }
    }
}

type Found = Option<(Option<String>, Value)>;

fn decode(state: &str) -> Result<Value, AuthError> {
    serde_json::from_str(state).map_err(|e| AuthError::Db(sqlx::Error::Decode(Box::new(e))))
}

fn encode(state: &Value) -> Result<String, AuthError> {
    serde_json::to_string(state).map_err(|e| AuthError::Db(sqlx::Error::Decode(Box::new(e))))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn ticket_id(token: &str) -> String {
    hex(&hash_token(token))
}

async fn insert(
    db: &mut SqliteConnection,
    id: &str,
    kind: ChallengeKind,
    user_id: Option<&str>,
    state: &Value,
    ttl_s: i64,
    now: i64,
) -> Result<(), AuthError> {
    sqlx::query!("DELETE FROM auth_challenges WHERE expires_at <= ?", now)
        .execute(&mut *db)
        .await?;
    let kind = kind.as_str();
    let state = encode(state)?;
    let expires_at = now + ttl_s;
    sqlx::query!(
        "INSERT INTO auth_challenges (id, kind, user_id, state, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
        id,
        kind,
        user_id,
        state,
        now,
        expires_at
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn fetch(
    db: &mut SqliteConnection,
    id: &str,
    kind: ChallengeKind,
    now: i64,
) -> Result<Found, AuthError> {
    let kind = kind.as_str();
    let row = sqlx::query!(
        "SELECT user_id, state FROM auth_challenges WHERE id = ? AND kind = ? AND expires_at > ?",
        id,
        kind,
        now
    )
    .fetch_optional(db)
    .await?;
    row.map(|r| Ok((r.user_id, decode(&r.state)?))).transpose()
}

async fn consume(
    db: &mut SqliteConnection,
    id: &str,
    kind: ChallengeKind,
    now: i64,
) -> Result<Found, AuthError> {
    let kind = kind.as_str();
    let row = sqlx::query!(
        "DELETE FROM auth_challenges WHERE id = ? AND kind = ? AND expires_at > ? \
         RETURNING user_id, state",
        id,
        kind,
        now
    )
    .fetch_optional(db)
    .await?;
    row.map(|r| Ok((r.user_id, decode(&r.state)?))).transpose()
}

async fn remove(db: &mut SqliteConnection, id: &str) -> Result<(), AuthError> {
    sqlx::query!("DELETE FROM auth_challenges WHERE id = ?", id)
        .execute(db)
        .await?;
    Ok(())
}

/// Stores `state` under a fresh ULID and returns it. Expired rows are swept first.
pub async fn put(
    db: &mut SqliteConnection,
    kind: ChallengeKind,
    user_id: Option<&str>,
    state: &Value,
    ttl_s: i64,
    now: i64,
) -> Result<String, AuthError> {
    let id = Ulid::generate().to_string();
    insert(db, &id, kind, user_id, state, ttl_s, now).await?;
    Ok(id)
}

/// Removes and returns the challenge. Of concurrent callers exactly one gets it;
/// a wrong kind or an expired row is `None`.
pub async fn take(
    db: &mut SqliteConnection,
    id: &str,
    kind: ChallengeKind,
    now: i64,
) -> Result<Found, AuthError> {
    consume(db, id, kind, now).await
}

/// Like [`take`] but leaves the row in place.
pub async fn get(
    db: &mut SqliteConnection,
    id: &str,
    kind: ChallengeKind,
    now: i64,
) -> Result<Found, AuthError> {
    fetch(db, id, kind, now).await
}

pub async fn delete(db: &mut SqliteConnection, id: &str) -> Result<(), AuthError> {
    remove(db, id).await
}

/// Stores `state` for a bearer ticket and returns the ticket (shown once).
pub async fn put_secret(
    db: &mut SqliteConnection,
    kind: ChallengeKind,
    user_id: Option<&str>,
    state: &Value,
    ttl_s: i64,
    now: i64,
) -> Result<String, AuthError> {
    let (token, hash) = new_token();
    insert(db, &hex(&hash), kind, user_id, state, ttl_s, now).await?;
    Ok(token)
}

pub async fn get_secret(
    db: &mut SqliteConnection,
    token: &str,
    kind: ChallengeKind,
    now: i64,
) -> Result<Found, AuthError> {
    fetch(db, &ticket_id(token), kind, now).await
}

pub async fn take_secret(
    db: &mut SqliteConnection,
    token: &str,
    kind: ChallengeKind,
    now: i64,
) -> Result<Found, AuthError> {
    consume(db, &ticket_id(token), kind, now).await
}

pub async fn delete_secret(db: &mut SqliteConnection, token: &str) -> Result<(), AuthError> {
    remove(db, &ticket_id(token)).await
}
