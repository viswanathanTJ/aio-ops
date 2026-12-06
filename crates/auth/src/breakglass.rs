//! Break-glass account recovery, run by an operator from the server's shell.

use aio_ops_db::sqlx::{self, SqlitePool};
use ulid::Ulid;

use crate::AuthError;
use crate::enrol::ENROL_TTL_S;
use crate::token::new_token;

/// Resets a user's passkeys and issues an enrolment link, in one IMMEDIATE
/// transaction (any failure leaves the account as it was). A password and
/// authenticator app, if set, are untouched:
///
/// 1. deletes the passkeys
/// 2. revokes every session
/// 3. deletes the recovery codes
/// 4. marks earlier unused enrolment links used
/// 5. inserts a new enrolment link
///
/// Returns the link token, shown once.
pub async fn reset_passkeys(
    pool: &SqlitePool,
    user_id: &str,
    created_by: &str,
    now: i64,
) -> Result<String, AuthError> {
    let (token, hash) = new_token();
    let hash = hash.as_slice();
    let id = Ulid::generate().to_string();
    let expires_at = now + ENROL_TTL_S;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    crate::passkeys::delete_all_for_user(&mut tx, user_id).await?;
    crate::sessions::revoke_all_for_user(&mut tx, user_id, now).await?;
    sqlx::query!("DELETE FROM recovery_codes WHERE user_id = ?", user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "UPDATE enrolment_links SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
        now,
        user_id
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "INSERT INTO enrolment_links \
         (id, token_hash, user_id, purpose, created_by, created_at, expires_at) \
         VALUES (?, ?, ?, 'reset_passkeys', ?, ?, ?)",
        id,
        hash,
        user_id,
        created_by,
        now,
        expires_at
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(token)
}
