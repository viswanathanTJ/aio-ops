//! First-run setup: the one-time token and the progress of the wizard.

use std::net::IpAddr;
use std::str::FromStr;

use aio_ops_db::sqlx::{self, SqliteConnection, SqlitePool};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    AuthError,
    token::{hash_token, new_token},
};

/// How long a setup link works.
pub const SETUP_TOKEN_TTL_S: i64 = 1800;

/// The settings key holding the address setup finished from (spec §5.3, §6).
pub const SETUP_IP_KEY: &str = "access.setup_ip";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistDecision {
    AllowCurrent,
    Ranges,
    Skipped,
}

impl AllowlistDecision {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowCurrent => "allow_current",
            Self::Ranges => "ranges",
            Self::Skipped => "skipped",
        }
    }
}

impl FromStr for AllowlistDecision {
    type Err = AuthError;

    fn from_str(s: &str) -> Result<Self, AuthError> {
        match s {
            "allow_current" => Ok(Self::AllowCurrent),
            "ranges" => Ok(Self::Ranges),
            "skipped" => Ok(Self::Skipped),
            _ => Err(AuthError::Db(sqlx::Error::Decode(
                format!("setup_state.allowlist_decision holds {s:?}").into(),
            ))),
        }
    }
}

/// The wizard's progress, as stored. `allowlist_decision` is a v0.0.2 column:
/// nothing writes it any more and finishing no longer needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupState {
    pub completed_at: Option<i64>,
    pub owner_user_id: Option<String>,
    pub allowlist_decision: Option<AllowlistDecision>,
    pub recovery_generated_at: Option<i64>,
    pub recovery_ack_at: Option<i64>,
    pub kit_downloaded_at: Option<i64>,
}

/// The first thing still missing before setup can finish, as the message the
/// person sees. The one definition behind `can_finish` and the finish error.
#[must_use]
pub fn missing_step(st: &SetupState, passkeys: i64) -> Option<&'static str> {
    if st.owner_user_id.is_none() {
        Some("Create the owner account first.")
    } else if passkeys == 0 {
        Some("Add a passkey first.")
    } else if st.recovery_generated_at.is_none() || st.recovery_ack_at.is_none() {
        Some("Save your recovery codes first.")
    } else if st.kit_downloaded_at.is_none() {
        Some("Download your recovery kit first.")
    } else {
        None
    }
}

/// Whether setup can finish for `owner_id`: it is the recorded owner, has at
/// least one passkey, and its recovery codes were generated, acknowledged and
/// the kit downloaded.
pub async fn can_finish(db: &mut SqliteConnection, owner_id: &str) -> Result<bool, AuthError> {
    let st = state(&mut *db).await?;
    if st.owner_user_id.as_deref() != Some(owner_id) {
        return Ok(false);
    }
    let passkeys = crate::passkeys::count(&mut *db, owner_id).await?;
    Ok(missing_step(&st, passkeys).is_none())
}

/// Stores the address setup finished from as `settings['access.setup_ip']` =
/// `{"ip": <canonical>, "saved_at": now}`, inside the caller's transaction.
/// It writes no allowlist row: the M0 gate would enforce it (spec §6).
pub async fn save_setup_ip(
    db: &mut SqliteConnection,
    ip: IpAddr,
    now: i64,
) -> Result<(), AuthError> {
    let key = SETUP_IP_KEY;
    let json =
        serde_json::json!({ "ip": ip.to_canonical().to_string(), "saved_at": now }).to_string();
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

/// The link a person opens: `public_url` + `/setup?token=…`.
#[must_use]
pub fn link(public_url: &Url, token: &str) -> Url {
    let mut url = public_url.clone();
    url.set_path("/setup");
    url.set_query(Some(&format!("token={token}")));
    url.set_fragment(None);
    url
}

pub async fn is_complete(db: &mut SqliteConnection) -> Result<bool, AuthError> {
    let done = sqlx::query_scalar!(
        r#"SELECT completed_at IS NOT NULL AS "done!: bool" FROM setup_state WHERE id = 1"#
    )
    .fetch_one(db)
    .await?;
    Ok(done)
}

/// Mints a setup token (shown once) and retires every earlier one. Runs in one
/// IMMEDIATE transaction. After setup is complete it is a `Conflict`.
pub async fn issue_token(pool: &SqlitePool, now: i64) -> Result<String, AuthError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let token = issue_token_in(&mut tx, now).await?;
    tx.commit().await?;
    Ok(token)
}

/// [`issue_token`] inside the caller's `BEGIN IMMEDIATE` transaction, which the
/// caller commits together with its audit row.
pub async fn issue_token_in(db: &mut SqliteConnection, now: i64) -> Result<String, AuthError> {
    let (token, hash) = new_token();
    let hash = hash.as_slice();
    let expires_at = now + SETUP_TOKEN_TTL_S;
    if is_complete(&mut *db).await? {
        return Err(AuthError::Conflict("Setup is already complete.".to_owned()));
    }
    sqlx::query!(
        "UPDATE setup_tokens SET used_at = ? WHERE used_at IS NULL",
        now
    )
    .execute(&mut *db)
    .await?;
    sqlx::query!(
        "INSERT INTO setup_tokens (token_hash, created_at, expires_at) VALUES (?, ?, ?)",
        hash,
        now,
        expires_at
    )
    .execute(&mut *db)
    .await?;
    Ok(token)
}

/// Whether `token` is unused and unexpired while setup is still open.
pub async fn check_token(
    db: &mut SqliteConnection,
    token: &str,
    now: i64,
) -> Result<bool, AuthError> {
    let hash = hash_token(token);
    let hash = hash.as_slice();
    let open = sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "n!: i64" FROM setup_tokens t, setup_state s
           WHERE t.token_hash = ? AND t.used_at IS NULL AND t.expires_at > ?
             AND s.id = 1 AND s.completed_at IS NULL"#,
        hash,
        now
    )
    .fetch_one(db)
    .await?;
    Ok(open == 1)
}

pub async fn state(db: &mut SqliteConnection) -> Result<SetupState, AuthError> {
    let r = sqlx::query!(
        "SELECT completed_at, owner_user_id, allowlist_decision, recovery_generated_at, \
                recovery_ack_at, kit_downloaded_at FROM setup_state WHERE id = 1"
    )
    .fetch_one(db)
    .await?;
    Ok(SetupState {
        completed_at: r.completed_at,
        owner_user_id: r.owner_user_id,
        allowlist_decision: r
            .allowlist_decision
            .as_deref()
            .map(str::parse)
            .transpose()?,
        recovery_generated_at: r.recovery_generated_at,
        recovery_ack_at: r.recovery_ack_at,
        kit_downloaded_at: r.kit_downloaded_at,
    })
}

pub async fn set_owner(db: &mut SqliteConnection, user_id: &str) -> Result<(), AuthError> {
    sqlx::query!(
        "UPDATE setup_state SET owner_user_id = ? WHERE id = 1 AND completed_at IS NULL",
        user_id
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Records a fresh set of recovery codes. The earlier acknowledgement and kit
/// download belonged to the old set, so both are cleared (P21).
pub async fn mark_recovery_generated(db: &mut SqliteConnection, now: i64) -> Result<(), AuthError> {
    sqlx::query!(
        "UPDATE setup_state SET recovery_generated_at = ?, recovery_ack_at = NULL, \
                kit_downloaded_at = NULL WHERE id = 1 AND completed_at IS NULL",
        now
    )
    .execute(db)
    .await?;
    Ok(())
}

/// `false` unless codes were generated first.
pub async fn ack_recovery(db: &mut SqliteConnection, now: i64) -> Result<bool, AuthError> {
    let done = sqlx::query!(
        "UPDATE setup_state SET recovery_ack_at = ? \
         WHERE id = 1 AND completed_at IS NULL AND recovery_generated_at IS NOT NULL",
        now
    )
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// `false` unless the codes were acknowledged first.
pub async fn mark_kit_downloaded(db: &mut SqliteConnection, now: i64) -> Result<bool, AuthError> {
    let done = sqlx::query!(
        "UPDATE setup_state SET kit_downloaded_at = ? \
         WHERE id = 1 AND completed_at IS NULL AND recovery_ack_at IS NOT NULL",
        now
    )
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Spends `token` and stamps `completed_at`, in one IMMEDIATE transaction.
/// `true` for exactly one caller: the token must be unused and unexpired and
/// setup still open, so a second finisher (or a replay) gets `false`.
///
/// The stamping UPDATE also requires every step (owner, a passkey, recovery
/// generated, acknowledged and kit downloaded) at commit time, so a step undone by a
/// concurrent request after the caller's own check makes this `false` and
/// leaves the token unspent and setup open.
pub async fn complete(pool: &SqlitePool, token: &str, now: i64) -> Result<bool, AuthError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    if complete_in(&mut tx, token, now).await? {
        tx.commit().await?;
        Ok(true)
    } else {
        tx.rollback().await?;
        Ok(false)
    }
}

/// [`complete`] inside the caller's `BEGIN IMMEDIATE` transaction. On `false`
/// the caller must roll back: the token may already be marked spent. On `true`
/// the caller commits, together with its audit row.
pub async fn complete_in(
    db: &mut SqliteConnection,
    token: &str,
    now: i64,
) -> Result<bool, AuthError> {
    let hash = hash_token(token);
    let hash = hash.as_slice();
    let spent = sqlx::query!(
        "UPDATE setup_tokens SET used_at = ? \
         WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
        now,
        hash,
        now
    )
    .execute(&mut *db)
    .await?
    .rows_affected();
    let stamped = sqlx::query!(
        "UPDATE setup_state SET completed_at = ? \
         WHERE id = 1 AND completed_at IS NULL \
           AND owner_user_id IS NOT NULL AND recovery_generated_at IS NOT NULL \
           AND recovery_ack_at IS NOT NULL AND kit_downloaded_at IS NOT NULL \
           AND EXISTS (SELECT 1 FROM passkeys WHERE user_id = setup_state.owner_user_id)",
        now
    )
    .execute(&mut *db)
    .await?
    .rows_affected();
    Ok(spent == 1 && stamped == 1)
}
