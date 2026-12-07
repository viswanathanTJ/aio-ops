//! Browser sessions: opaque bearer tokens stored only as their SHA-256, with
//! idle and absolute limits and short-lived step-up levels.

use aio_ops_db::sqlx::{self, SqliteConnection};
use ulid::Ulid;

use crate::{
    AuthError,
    token::{hash_token, new_token},
};

/// A session unused for this long (seconds) is dead.
pub const IDLE_S: i64 = 43_200;
/// A session never outlives this age, however active.
pub const ABSOLUTE_S: i64 = 604_800;
/// `last_seen_at` is written at most this often.
pub const TOUCH_S: i64 = 60;
/// The longest user agent kept, in characters, in sessions and audit rows.
pub const USER_AGENT_MAX: usize = 256;

/// `ua` cut to [`USER_AGENT_MAX`] characters (never inside a character).
#[must_use]
pub fn cap_user_agent(ua: &str) -> String {
    ua.chars().take(USER_AGENT_MAX).collect()
}

/// A re-authentication level that unlocks sensitive actions for a while.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUp {
    Sudo,
    Secrets,
}

impl StepUp {
    #[must_use]
    pub fn duration_s(self) -> i64 {
        match self {
            Self::Sudo => 600,
            Self::Secrets => 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub sudo_until: Option<i64>,
    pub secrets_until: Option<i64>,
}

impl Session {
    /// Whether `level` was granted and has not yet lapsed at `now`.
    #[must_use]
    pub fn has(&self, level: StepUp, now: i64) -> bool {
        let until = match level {
            StepUp::Sudo => self.sudo_until,
            StepUp::Secrets => self.secrets_until,
        };
        until.is_some_and(|u| now < u)
    }
}

/// Starts a session and returns its bearer token (shown once) with the row.
pub async fn create(
    db: &mut SqliteConnection,
    user_id: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
    now: i64,
) -> Result<(String, Session), AuthError> {
    let (token, hash) = new_token();
    let hash = hash.to_vec();
    let id = Ulid::generate().to_string();
    let expires_at = now + ABSOLUTE_S;
    let user_agent: Option<String> = user_agent.map(cap_user_agent);
    sqlx::query!(
        "INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen_at, expires_at, ip, user_agent) \
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7)",
        id,
        hash,
        user_id,
        now,
        expires_at,
        ip,
        user_agent,
    )
    .execute(&mut *db)
    .await?;
    let session = by_id(db, &id).await?.ok_or(AuthError::NotFound)?;
    Ok((token, session))
}

async fn by_id(db: &mut SqliteConnection, id: &str) -> Result<Option<Session>, AuthError> {
    Ok(sqlx::query_as!(
        Session,
        r#"SELECT id AS "id!", user_id, created_at, last_seen_at, expires_at, ip, user_agent,
                  sudo_until, secrets_until
           FROM sessions WHERE id = ?"#,
        id
    )
    .fetch_optional(db)
    .await?)
}

/// The live session for `token`, or `None` if it is unknown, revoked, idle,
/// past its absolute limit or its user is disabled. With `touch`, updates
/// `last_seen_at` (at most once per [`TOUCH_S`]); without it (a background
/// poll, `X-AIO-Background: 1`) the session is read but not kept alive.
pub async fn lookup(
    db: &mut SqliteConnection,
    token: &str,
    now: i64,
    touch: bool,
) -> Result<Option<Session>, AuthError> {
    let hash = hash_token(token).to_vec();
    let found = sqlx::query_as!(
        Session,
        r#"SELECT s.id AS "id!", s.user_id, s.created_at, s.last_seen_at, s.expires_at, s.ip,
                  s.user_agent, s.sudo_until, s.secrets_until
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?1 AND s.revoked_at IS NULL AND u.disabled_at IS NULL
             AND s.last_seen_at + ?2 > ?3 AND s.expires_at > ?3"#,
        hash,
        IDLE_S,
        now
    )
    .fetch_optional(&mut *db)
    .await?;
    let Some(mut session) = found else {
        return Ok(None);
    };
    if touch && now - session.last_seen_at >= TOUCH_S {
        sqlx::query!(
            "UPDATE sessions SET last_seen_at = ?1 WHERE id = ?2 AND last_seen_at < ?1",
            now,
            session.id
        )
        .execute(db)
        .await?;
        session.last_seen_at = now;
    }
    Ok(Some(session))
}

/// Replaces a session with a fresh one for the same user (after sign-in or a
/// privilege change). The old token dies; step-up levels are not carried over.
/// The new session gets a fresh `created_at` and `expires_at`, so rotating
/// restarts the absolute limit. A missing or already revoked `old_id` is
/// `NotFound` and mints nothing.
///
/// Call it inside a transaction you pass in: the revoke and the new session
/// must land together, or a failure could leave the user with neither.
pub async fn rotate(
    db: &mut SqliteConnection,
    old_id: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
    now: i64,
) -> Result<(String, Session), AuthError> {
    let old = by_id(db, old_id).await?.ok_or(AuthError::NotFound)?;
    let revoked = sqlx::query!(
        "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        now,
        old_id
    )
    .execute(&mut *db)
    .await?
    .rows_affected();
    if revoked == 0 {
        return Err(AuthError::NotFound);
    }
    create(db, &old.user_id, ip, user_agent, now).await
}

pub async fn revoke(db: &mut SqliteConnection, id: &str, now: i64) -> Result<(), AuthError> {
    sqlx::query!(
        "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        now,
        id
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Revokes every live session of the user and returns how many it ended.
pub async fn revoke_all_for_user(
    db: &mut SqliteConnection,
    user_id: &str,
    now: i64,
) -> Result<u64, AuthError> {
    Ok(sqlx::query!(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        now,
        user_id
    )
    .execute(db)
    .await?
    .rows_affected())
}

/// Revokes the user's live sessions except `keep_id` and returns how many it
/// ended. A credential change calls it in the same transaction as the change.
pub async fn revoke_others(
    db: &mut SqliteConnection,
    user_id: &str,
    keep_id: &str,
    now: i64,
) -> Result<u64, AuthError> {
    Ok(sqlx::query!(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
        now,
        user_id,
        keep_id
    )
    .execute(db)
    .await?
    .rows_affected())
}

/// The user's live (not revoked, not idle, not expired) sessions, newest first.
pub async fn list_for_user(
    db: &mut SqliteConnection,
    user_id: &str,
    now: i64,
) -> Result<Vec<Session>, AuthError> {
    Ok(sqlx::query_as!(
        Session,
        r#"SELECT id AS "id!", user_id, created_at, last_seen_at, expires_at, ip, user_agent,
                  sudo_until, secrets_until
           FROM sessions
           WHERE user_id = ?1 AND revoked_at IS NULL AND last_seen_at + ?2 > ?3 AND expires_at > ?3
           ORDER BY created_at DESC, id DESC"#,
        user_id,
        IDLE_S,
        now
    )
    .fetch_all(db)
    .await?)
}

/// Grants `level` until `now + duration` and returns that instant.
pub async fn grant(
    db: &mut SqliteConnection,
    id: &str,
    level: StepUp,
    now: i64,
) -> Result<i64, AuthError> {
    let until = now + level.duration_s();
    let updated = match level {
        StepUp::Sudo => {
            sqlx::query!(
                "UPDATE sessions SET sudo_until = ? WHERE id = ? AND revoked_at IS NULL",
                until,
                id
            )
            .execute(db)
            .await?
        }
        StepUp::Secrets => {
            sqlx::query!(
                "UPDATE sessions SET secrets_until = ? WHERE id = ? AND revoked_at IS NULL",
                until,
                id
            )
            .execute(db)
            .await?
        }
    }
    .rows_affected();
    if updated == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(until)
}
