//! Invites: a single-use link that lets a new operator or viewer create their
//! own account. The token is stored only as its SHA-256.
//!
//! Claiming creates the user disabled and bound to the invite; finishing
//! enrolment enables them. Revoking an invite deletes a pending user.

use aio_ops_db::sqlx::{self, SqliteConnection};
use ulid::Ulid;
use url::Url;

use crate::{
    AuthError, Role, User,
    token::{hash_token, new_token},
    users,
};

/// How long an invite works (seconds): 48 hours.
pub const INVITE_TTL_S: i64 = 172_800;

const EMAIL_RULE: &str = "Enter a valid email address or leave it empty.";

/// What an invitee is told when their invite ran out.
pub const EXPIRED: &str = "This invite has expired. Ask for a new one.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub id: String,
    pub role: Role,
    pub email: Option<String>,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub user_id: Option<String>,
    pub used_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteStatus {
    Pending,
    Claimed,
    Expired,
}

impl Invite {
    /// Expired wins over claimed: a claim cannot be finished after expiry.
    #[must_use]
    pub fn status(&self, now: i64) -> InviteStatus {
        if now >= self.expires_at {
            InviteStatus::Expired
        } else if self.user_id.is_some() {
            InviteStatus::Claimed
        } else {
            InviteStatus::Pending
        }
    }
}

/// What a token resolves to. A used invite is `Unknown`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Live(Invite),
    Expired(Invite),
    Unknown,
}

struct Row {
    id: String,
    role: String,
    email: Option<String>,
    created_by: String,
    created_at: i64,
    expires_at: i64,
    user_id: Option<String>,
    used_at: Option<i64>,
}

impl TryFrom<Row> for Invite {
    type Error = AuthError;

    fn try_from(r: Row) -> Result<Self, AuthError> {
        Ok(Self {
            id: r.id,
            role: r.role.parse().map_err(|_| {
                AuthError::Db(sqlx::Error::Decode(
                    format!("invites.role holds {:?}", r.role).into(),
                ))
            })?,
            email: r.email,
            created_by: r.created_by,
            created_at: r.created_at,
            expires_at: r.expires_at,
            user_id: r.user_id,
            used_at: r.used_at,
        })
    }
}

/// Trims `raw` and checks it loosely: one `@` with text on both sides, no
/// whitespace, at most 254 characters.
pub fn validate_email(raw: &str) -> Result<String, AuthError> {
    let email = raw.trim();
    let ok = email.chars().count() <= 254
        && !email.chars().any(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if ok {
        Ok(email.to_owned())
    } else {
        Err(AuthError::Validation(EMAIL_RULE.to_owned()))
    }
}

/// A blank email is none; anything else must pass [`validate_email`].
fn optional_email(raw: Option<&str>) -> Result<Option<String>, AuthError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(e) => validate_email(e).map(Some),
    }
}

/// Mints an invite and returns its token (shown once) with the row.
pub async fn create(
    db: &mut SqliteConnection,
    role: Role,
    email: Option<&str>,
    created_by: &str,
    now: i64,
) -> Result<(String, Invite), AuthError> {
    if role == Role::Owner {
        return Err(AuthError::Validation(
            "Invites are for operators and viewers.".to_owned(),
        ));
    }
    let email = optional_email(email)?;
    let (token, hash) = new_token();
    let hash = hash.to_vec();
    let id = Ulid::generate().to_string();
    let role = role.as_str();
    let expires_at = now + INVITE_TTL_S;
    sqlx::query!(
        "INSERT INTO invites (id, token_hash, role, email, created_by, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        id,
        hash,
        role,
        email,
        created_by,
        now,
        expires_at,
    )
    .execute(&mut *db)
    .await?;
    let invite = by_id(db, &id).await?.ok_or(AuthError::NotFound)?;
    Ok((token, invite))
}

/// The link a person opens: `public_url` + `/invite?token=…`. A sub-path in
/// `public_url` (`https://ops.example.com/panel`) is kept.
#[must_use]
pub fn link(public_url: &Url, token: &str) -> Url {
    let mut url = public_url.clone();
    let path = format!("{}/invite", public_url.path().trim_end_matches('/'));
    url.set_path(&path);
    url.set_query(Some(&format!("token={token}")));
    url.set_fragment(None);
    url
}

async fn by_id(db: &mut SqliteConnection, id: &str) -> Result<Option<Invite>, AuthError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", role, email, created_by, created_at, expires_at, user_id, used_at
           FROM invites WHERE id = ?"#,
        id
    )
    .fetch_optional(db)
    .await?
    .map(Invite::try_from)
    .transpose()
}

pub async fn lookup(db: &mut SqliteConnection, token: &str, now: i64) -> Result<Lookup, AuthError> {
    let hash = hash_token(token).to_vec();
    let row = sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", role, email, created_by, created_at, expires_at, user_id, used_at
           FROM invites WHERE token_hash = ?"#,
        hash
    )
    .fetch_optional(db)
    .await?
    .map(Invite::try_from)
    .transpose()?;
    Ok(match row {
        None => Lookup::Unknown,
        Some(i) if i.used_at.is_some() => Lookup::Unknown,
        Some(i) if now >= i.expires_at => Lookup::Expired(i),
        Some(i) => Lookup::Live(i),
    })
}

/// Unused invites, newest first.
pub async fn list_open(db: &mut SqliteConnection) -> Result<Vec<Invite>, AuthError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", role, email, created_by, created_at, expires_at, user_id, used_at
           FROM invites WHERE used_at IS NULL ORDER BY created_at DESC, id DESC"#
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .map(Invite::try_from)
    .collect()
}

const BUSY: &str = "This invite is already being used.";

/// Creates the invitee (disabled, with the invite's role) and binds the
/// invite to them. Run it in the caller's IMMEDIATE transaction: a `Conflict`
/// means the caller drops the transaction. A claim that finds the invite taken
/// or expired also removes the user it just made, so it is safe on a plain
/// connection too.
pub async fn claim(
    db: &mut SqliteConnection,
    invite_id: &str,
    username_raw: &str,
    display_name: &str,
    email: Option<&str>,
    now: i64,
) -> Result<User, AuthError> {
    let email = optional_email(email)?;
    let role = sqlx::query_scalar!(r#"SELECT role FROM invites WHERE id = ?"#, invite_id)
        .fetch_optional(&mut *db)
        .await?
        .ok_or_else(|| AuthError::Conflict(BUSY.to_owned()))?;
    let user = users::create_disabled(
        db,
        username_raw,
        display_name,
        email.as_deref(),
        role.parse()?,
        now,
    )
    .await?;
    let bound = sqlx::query!(
        "UPDATE invites SET user_id = ? \
         WHERE id = ? AND user_id IS NULL AND used_at IS NULL AND expires_at > ?",
        user.id,
        invite_id,
        now
    )
    .execute(&mut *db)
    .await?
    .rows_affected();
    if bound == 0 {
        users::delete(db, &user.id).await?;
        return Err(AuthError::Conflict(BUSY.to_owned()));
    }
    Ok(user)
}

/// Spends the invite and enables its claimed user.
pub async fn complete(
    db: &mut SqliteConnection,
    invite_id: &str,
    now: i64,
) -> Result<User, AuthError> {
    let done = sqlx::query!(
        "UPDATE invites SET used_at = ? \
         WHERE id = ? AND used_at IS NULL AND user_id IS NOT NULL AND expires_at > ?",
        now,
        invite_id,
        now
    )
    .execute(&mut *db)
    .await?
    .rows_affected();
    if done == 0 {
        return Err(AuthError::Conflict(
            "This invite can no longer be used.".to_owned(),
        ));
    }
    let user_id = sqlx::query_scalar!("SELECT user_id FROM invites WHERE id = ?", invite_id)
        .fetch_one(&mut *db)
        .await?
        .ok_or(AuthError::NotFound)?;
    users::set_disabled(db, &user_id, None).await?;
    users::by_id(db, &user_id).await?.ok_or(AuthError::NotFound)
}

/// Deletes the invite and, if its user never finished, that user too.
/// `false` if there was no such invite.
pub async fn revoke(db: &mut SqliteConnection, id: &str) -> Result<bool, AuthError> {
    let Some(invite) = by_id(db, id).await? else {
        return Ok(false);
    };
    if let (Some(user_id), None) = (&invite.user_id, invite.used_at) {
        // The invite row goes with the user (ON DELETE CASCADE).
        users::delete(db, user_id).await?;
    }
    sqlx::query!("DELETE FROM invites WHERE id = ?", id)
        .execute(db)
        .await?;
    Ok(true)
}

/// Where a claimed invite stands, read inside the caller's transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimState {
    /// Still bound to the user, unused and in date.
    Live,
    /// Bound to the user and unused, but past its expiry.
    Expired,
    /// Revoked, used, or bound to someone else.
    Gone,
}

/// Re-reads the invite inside the caller's IMMEDIATE transaction, so a
/// credential step cannot land after the invite was revoked, finished or ran
/// out while the request waited for the write lock.
pub async fn claim_state(
    db: &mut SqliteConnection,
    invite_id: &str,
    user_id: &str,
    now: i64,
) -> Result<ClaimState, AuthError> {
    let expires_at = sqlx::query_scalar!(
        "SELECT expires_at FROM invites WHERE id = ? AND user_id = ? AND used_at IS NULL",
        invite_id,
        user_id
    )
    .fetch_optional(db)
    .await?;
    Ok(match expires_at {
        None => ClaimState::Gone,
        Some(at) if now >= at => ClaimState::Expired,
        Some(_) => ClaimState::Live,
    })
}

/// Revokes every unused invite `creator_id` made, with [`revoke`]'s clean-up
/// of half-made accounts, and returns their ids. Run it in the transaction
/// that takes `creator_id` out of the enabled owners.
pub async fn revoke_created_by(
    db: &mut SqliteConnection,
    creator_id: &str,
) -> Result<Vec<String>, AuthError> {
    let ids = sqlx::query_scalar!(
        r#"SELECT id AS "id!" FROM invites WHERE created_by = ? AND used_at IS NULL ORDER BY id"#,
        creator_id
    )
    .fetch_all(&mut *db)
    .await?;
    for id in &ids {
        revoke(db, id).await?;
    }
    Ok(ids)
}

/// Whether the user claimed an invite and has not finished enrolling.
pub async fn is_pending(db: &mut SqliteConnection, user_id: &str) -> Result<bool, AuthError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS(SELECT 1 FROM invites WHERE user_id = ? AND used_at IS NULL) AS "p!: bool""#,
        user_id
    )
    .fetch_one(db)
    .await?)
}
