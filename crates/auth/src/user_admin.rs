//! User administration: role changes, disabling, removal and the overview
//! list, with the last-owner guard (C7).
//!
//! Every function expects the caller's `BEGIN IMMEDIATE` transaction: the
//! guard counts enabled owners inside it, so two concurrent demotions cannot
//! both pass. The caller writes the audit row in the same transaction.
//! The library does not check the actor's role; the API layer does.

use aio_ops_db::sqlx::{self, SqliteConnection};

use crate::{
    AuthError, Role, User, guards,
    sessions::{self, IDLE_S},
    settings::{self, AuthMethods},
    users,
};

pub const LAST_OWNER: &str = "There must be at least one owner.";
pub const NOT_SELF: &str = "You can't disable or remove your own account.";
pub const PENDING: &str = "This person hasn't finished accepting their invite.";

/// Why a user cannot be made an owner: they could not sign in with the
/// methods that are turned on, and every owner must be able to.
#[must_use]
pub fn no_sign_in(methods: AuthMethods) -> &'static str {
    match (methods.passkey, methods.password_totp) {
        (true, false) => {
            "They can't be an owner until they add a passkey. Passkeys are the only sign-in method turned on."
        }
        (false, true) => {
            "They can't be an owner until they add a password and an authenticator app. That is the only sign-in method turned on."
        }
        _ => {
            "They can't be an owner until they add a passkey, or a password and an authenticator app."
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleChange {
    pub from: Role,
    pub to: Role,
}

fn conflict(msg: &str) -> AuthError {
    AuthError::Conflict(msg.to_owned())
}

async fn target(db: &mut SqliteConnection, id: &str) -> Result<User, AuthError> {
    users::by_id(db, id).await?.ok_or(AuthError::NotFound)
}

/// Whether taking `user` out of the enabled owners would leave none. Counts
/// before the write, which inside the IMMEDIATE transaction is the same
/// answer as counting after and keeps a refused change from writing at all.
async fn would_orphan(db: &mut SqliteConnection, user: &User) -> Result<bool, AuthError> {
    Ok(user.role == Role::Owner
        && user.disabled_at.is_none()
        && users::enabled_owner_count(db).await? <= 1)
}

/// Changes `target_id`'s role. The same role is a no-op (`from == to`).
/// A new owner must be able to sign in with the methods turned on.
/// Another user's changed role ends all their sessions; for the actor's own
/// change the caller rotates the session and revokes the others.
pub async fn change_role(
    db: &mut SqliteConnection,
    actor: &User,
    target_id: &str,
    role: Role,
    now: i64,
) -> Result<RoleChange, AuthError> {
    let user = target(db, target_id).await?;
    if crate::invites::is_pending(db, &user.id).await? {
        return Err(conflict(PENDING));
    }
    let change = RoleChange {
        from: user.role,
        to: role,
    };
    if user.role == role {
        return Ok(change);
    }
    if role != Role::Owner && would_orphan(db, &user).await? {
        return Err(conflict(LAST_OWNER));
    }
    if role == Role::Owner {
        let methods = settings::auth_methods(db).await?;
        if !guards::usable(methods, guards::factors(db, &user.id).await?) {
            return Err(conflict(no_sign_in(methods)));
        }
    }
    users::set_role(db, &user.id, role).await?;
    if user.id != actor.id {
        sessions::revoke_all_for_user(db, &user.id, now).await?;
    }
    Ok(change)
}

/// Disables or enables `target_id`. Returns whether anything changed.
/// Disabling ends all the target's sessions.
pub async fn set_disabled(
    db: &mut SqliteConnection,
    actor: &User,
    target_id: &str,
    disabled: bool,
    now: i64,
) -> Result<bool, AuthError> {
    if target_id == actor.id {
        return Err(conflict(NOT_SELF));
    }
    let user = target(db, target_id).await?;
    if user.disabled_at.is_some() == disabled {
        return Ok(false);
    }
    if disabled {
        if would_orphan(db, &user).await? {
            return Err(conflict(LAST_OWNER));
        }
        users::set_disabled(db, &user.id, Some(now)).await?;
        sessions::revoke_all_for_user(db, &user.id, now).await?;
    } else {
        if crate::invites::is_pending(db, &user.id).await? {
            return Err(conflict(PENDING));
        }
        users::set_disabled(db, &user.id, None).await?;
    }
    Ok(true)
}

/// Deletes `target_id` and returns them (for the audit row).
pub async fn remove(
    db: &mut SqliteConnection,
    actor: &User,
    target_id: &str,
) -> Result<User, AuthError> {
    if target_id == actor.id {
        return Err(conflict(NOT_SELF));
    }
    let user = target(db, target_id).await?;
    if would_orphan(db, &user).await? {
        return Err(conflict(LAST_OWNER));
    }
    users::delete(db, &user.id).await?;
    Ok(user)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserOverview {
    pub user: User,
    pub passkey_count: i64,
    pub live_sessions: i64,
    pub last_active_at: Option<i64>,
    pub pending: bool,
}

/// Every user with their passkey and session counts; owners first, then by username.
pub async fn overview(db: &mut SqliteConnection, now: i64) -> Result<Vec<UserOverview>, AuthError> {
    let rows = sqlx::query!(
        r#"SELECT u.id AS "id!", u.username, u.email, u.display_name, u.role,
                  u.password_hash IS NOT NULL AS "has_password!: bool",
                  u.totp_secret IS NOT NULL AS "totp_enabled!: bool",
                  u.totp_last_step, u.created_at, u.disabled_at,
                  (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS "passkeys!: i64",
                  (SELECT COUNT(*) FROM sessions s
                    WHERE s.user_id = u.id AND s.revoked_at IS NULL
                      AND s.last_seen_at + ?1 > ?2 AND s.expires_at > ?2) AS "live!: i64",
                  (SELECT MAX(s.last_seen_at) FROM sessions s WHERE s.user_id = u.id) AS "last_active: i64",
                  EXISTS(SELECT 1 FROM invites i WHERE i.user_id = u.id AND i.used_at IS NULL) AS "pending!: bool"
           FROM users u
           ORDER BY u.role != 'owner', u.username"#,
        IDLE_S,
        now
    )
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(UserOverview {
                user: users::Row {
                    id: r.id,
                    username: r.username,
                    email: r.email,
                    display_name: r.display_name,
                    role: r.role,
                    has_password: r.has_password,
                    totp_enabled: r.totp_enabled,
                    totp_last_step: r.totp_last_step,
                    created_at: r.created_at,
                    disabled_at: r.disabled_at,
                }
                .try_into()?,
                passkey_count: r.passkeys,
                live_sessions: r.live,
                last_active_at: r.last_active,
                pending: r.pending,
            })
        })
        .collect()
}
