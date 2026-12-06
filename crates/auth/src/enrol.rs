//! Enrolment links: a single-use link that lets a user whose passkeys were
//! reset add new ones. The token is stored only as its SHA-256.

use aio_ops_db::sqlx::{self, SqliteConnection};
use url::Url;

use crate::AuthError;
use crate::token::hash_token;

/// How long an enrolment link works (seconds).
pub const ENROL_TTL_S: i64 = 1800;

/// The link a person opens: `public_url` + `/enrol?token=…`.
#[must_use]
pub fn link(public_url: &Url, token: &str) -> Url {
    let mut url = public_url.clone();
    url.set_path("/enrol");
    url.set_query(Some(&format!("token={token}")));
    url.set_fragment(None);
    url
}

/// The link id and user id for a token that is unused and unexpired and whose
/// user is not disabled; `None` for anything else.
pub async fn check(
    db: &mut SqliteConnection,
    token: &str,
    now: i64,
) -> Result<Option<(String, String)>, AuthError> {
    let hash = hash_token(token);
    let hash = hash.as_slice();
    let row = sqlx::query!(
        r#"SELECT l.id AS "id!", l.user_id AS "user_id!"
           FROM enrolment_links l JOIN users u ON u.id = l.user_id
           WHERE l.token_hash = ? AND l.used_at IS NULL AND l.expires_at > ?
             AND u.disabled_at IS NULL"#,
        hash,
        now
    )
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| (r.id, r.user_id)))
}

/// Spends the link. `true` for exactly one caller: the link must be unused and
/// unexpired, so a second finisher (or a replay) gets `false`.
pub async fn complete(
    db: &mut SqliteConnection,
    link_id: &str,
    now: i64,
) -> Result<bool, AuthError> {
    let done = sqlx::query!(
        "UPDATE enrolment_links SET used_at = ? \
         WHERE id = ? AND used_at IS NULL AND expires_at > ?",
        now,
        link_id,
        now
    )
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}
