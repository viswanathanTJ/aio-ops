//! Users and invites, administered by owners.
//!
//! Listing needs the owner role; every change needs owner and sudo
//! ([`RequireOwnerSudo`]). The library functions write no audit rows, so each
//! handler runs the change and its audit row in one `BEGIN IMMEDIATE`
//! transaction. Changing another user's role or disabling them signs them out
//! (C5); the last-owner guard and "not yourself" rules are conflicts (C6, C7).

use aio_ops_audit::AuditResult;
use aio_ops_auth::token::now_unix;
use aio_ops_auth::user_admin::{self, UserOverview};
use aio_ops_auth::{AuthError, Role, invites, sessions, users};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::cookies;
use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireOwner, RequireOwnerSudo};
use crate::routes::me::SessionView;
use crate::util::{Tx, actor_still_owner, audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// A role an owner can give.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RoleName {
    Owner,
    Operator,
    Viewer,
}

impl From<RoleName> for Role {
    fn from(r: RoleName) -> Self {
        match r {
            RoleName::Owner => Self::Owner,
            RoleName::Operator => Self::Operator,
            RoleName::Viewer => Self::Viewer,
        }
    }
}

/// A role an invite can carry (never owner).
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum InviteRole {
    Operator,
    Viewer,
}

impl From<InviteRole> for Role {
    fn from(r: InviteRole) -> Self {
        match r {
            InviteRole::Operator => Self::Operator,
            InviteRole::Viewer => Self::Viewer,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserView {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    /// `owner`, `operator` or `viewer`.
    pub role: String,
    /// `pending` (invite not finished; wins over disabled), `disabled` or `active`.
    pub status: String,
    pub passkey_count: i64,
    pub totp_enabled: bool,
    pub has_password: bool,
    pub live_sessions: i64,
    /// RFC 3339; null if the user never signed in.
    pub last_active_at: Option<String>,
    /// RFC 3339.
    pub created_at: String,
    /// `true` for the signed-in caller.
    pub you: bool,
}

impl UserView {
    fn of(o: UserOverview, caller_id: &str) -> Result<Self, ApiError> {
        let UserOverview {
            user,
            passkey_count,
            live_sessions,
            last_active_at,
            pending,
        } = o;
        let status = if pending {
            "pending"
        } else if user.disabled_at.is_some() {
            "disabled"
        } else {
            "active"
        };
        Ok(Self {
            you: user.id == caller_id,
            id: user.id,
            username: user.username,
            display_name: user.display_name,
            email: user.email,
            role: user.role.as_str().to_owned(),
            status: status.to_owned(),
            passkey_count,
            totp_enabled: user.totp_enabled,
            has_password: user.has_password,
            live_sessions,
            last_active_at: last_active_at.map(rfc3339).transpose()?,
            created_at: rfc3339(user.created_at)?,
        })
    }
}

/// What to change on a user. At least one field is required.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UserPatch {
    pub role: Option<RoleName>,
    pub disabled: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct InviteCreate {
    pub role: InviteRole,
    /// Optional; shown to the invitee as a hint.
    pub email: Option<String>,
}

/// A new invite. The link is shown only here.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteCreated {
    pub id: String,
    pub link: String,
    pub role: String,
    pub email: Option<String>,
    /// RFC 3339.
    pub expires_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InviteView {
    pub id: String,
    pub role: String,
    pub email: Option<String>,
    /// `pending`, `claimed` or `expired`.
    pub status: String,
    /// Username of the person who claimed it, if any.
    pub claimed_by: Option<String>,
    /// Username of the owner who made it, if that account still exists.
    pub created_by: Option<String>,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339.
    pub expires_at: String,
}

fn no_such(what: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("No such {what}."),
    )
}

/// Maps `NotFound` from the library to "No such user." and the rest as usual.
fn user_err(e: AuthError) -> ApiError {
    match e {
        AuthError::NotFound => no_such("user"),
        other => other.into(),
    }
}

async fn record(
    state: &AppState,
    tx: &mut Tx,
    action: &str,
    auth: &AuthSession,
    meta: &ReqMeta,
    target: &str,
    summary: serde_json::Value,
) -> Result<(), ApiError> {
    audit_in(
        state,
        tx,
        audit_ctx::entry(
            action,
            Some(&auth.user),
            meta,
            Some(target.to_owned()),
            summary,
            AuditResult::Ok,
        ),
    )
    .await
}

/// Revokes the open invites of someone who just stopped being an enabled
/// owner (demoted, disabled or removed), each with its own audit row, so a
/// departed owner's links cannot still mint accounts.
async fn revoke_invites_of(
    state: &AppState,
    tx: &mut Tx,
    auth: &AuthSession,
    meta: &ReqMeta,
    creator_id: &str,
) -> Result<(), ApiError> {
    for id in invites::revoke_created_by(tx, creator_id).await? {
        record(
            state,
            tx,
            "invite.revoked",
            auth,
            meta,
            &id,
            serde_json::json!({ "reason": "creator_removed" }),
        )
        .await?;
    }
    Ok(())
}

async fn overview_of(
    tx: &mut Tx,
    id: &str,
    caller_id: &str,
    now: i64,
) -> Result<UserView, ApiError> {
    let row = user_admin::overview(tx, now)
        .await?
        .into_iter()
        .find(|o| o.user.id == id)
        .ok_or_else(|| no_such("user"))?;
    UserView::of(row, caller_id)
}

/// Every user: owners first, then by username.
#[utoipa::path(
    get,
    path = "/api/users",
    responses(
        (status = 200, description = "The users", body = Vec<UserView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`)", body = ErrorBody),
    )
)]
pub(crate) async fn list_users(
    State(state): State<AppState>,
    RequireOwner(auth): RequireOwner,
) -> Result<Json<Vec<UserView>>, ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    user_admin::overview(&mut c, now)
        .await?
        .into_iter()
        .map(|o| UserView::of(o, &auth.user.id))
        .collect::<Result<Vec<_>, _>>()
        .map(Json)
}

/// Changes a user's role and/or disables or enables them. Another user whose
/// role changes or who is disabled is signed out everywhere. Changing your own
/// role signs out your other sessions and replaces this one (the response sets
/// the new cookie; the sudo window does not carry over). A new owner must be
/// able to sign in with the methods turned on. An owner who is demoted or
/// disabled loses their open invites.
#[utoipa::path(
    patch,
    path = "/api/users/{id}",
    params(("id" = String, Path, description = "User id")),
    request_body = UserPatch,
    responses(
        (status = 200, description = "The user after the change", body = UserView),
        (status = 400, description = "Nothing to change, or a bad body", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 404, description = "No such user", body = ErrorBody),
        (status = 409, description = "The last owner, yourself, an unfinished invite, or a new owner with no usable sign-in method", body = ErrorBody),
    )
)]
pub(crate) async fn patch_user(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    jar: CookieJar,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UserPatch>,
) -> Result<(CookieJar, Json<UserView>), ApiError> {
    if body.role.is_none() && body.disabled.is_none() {
        return Err(ApiError::validation(
            "Say what to change: a role or disabled.",
        ));
    }
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let mut new_token = None;
    if let Some(role) = body.role {
        let change = user_admin::change_role(&mut tx, &auth.user, &id, role.into(), now)
            .await
            .map_err(user_err)?;
        if change.from != change.to {
            record(
                &state,
                &mut tx,
                "user.role_changed",
                &auth,
                &meta,
                &id,
                serde_json::json!({ "from": change.from.as_str(), "to": change.to.as_str() }),
            )
            .await?;
            if change.from == Role::Owner {
                revoke_invites_of(&state, &mut tx, &auth, &meta, &id).await?;
            }
            if id == auth.user.id {
                let ip = meta.ip.to_string();
                let (token, fresh) = sessions::rotate(
                    &mut tx,
                    &auth.session.id,
                    Some(&ip),
                    meta.user_agent.as_deref(),
                    now,
                )
                .await?;
                sessions::revoke_others(&mut tx, &id, &fresh.id, now).await?;
                new_token = Some(token);
            }
        }
    }
    if let Some(disabled) = body.disabled
        && user_admin::set_disabled(&mut tx, &auth.user, &id, disabled, now)
            .await
            .map_err(user_err)?
    {
        record(
            &state,
            &mut tx,
            if disabled {
                "user.disabled"
            } else {
                "user.enabled"
            },
            &auth,
            &meta,
            &id,
            serde_json::json!({}),
        )
        .await?;
        if disabled {
            revoke_invites_of(&state, &mut tx, &auth, &meta, &id).await?;
        }
    }
    let view = overview_of(&mut tx, &id, &auth.user.id, now).await?;
    commit(tx).await?;
    // The cookie is issued only once the rotation is durable.
    let jar = match new_token {
        Some(t) => jar.add(cookies::session_cookie(&t)),
        None => jar,
    };
    Ok((jar, Json(view)))
}

/// Removes a user. Not yourself, and not the last owner. Their open invites
/// are revoked.
#[utoipa::path(
    delete,
    path = "/api/users/{id}",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 404, description = "No such user", body = ErrorBody),
        (status = 409, description = "Yourself, or the last owner", body = ErrorBody),
    )
)]
pub(crate) async fn delete_user(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let gone = user_admin::remove(&mut tx, &auth.user, &id)
        .await
        .map_err(user_err)?;
    record(
        &state,
        &mut tx,
        "user.removed",
        &auth,
        &meta,
        &id,
        serde_json::json!({ "username": gone.username }),
    )
    .await?;
    revoke_invites_of(&state, &mut tx, &auth, &meta, &id).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A user's live sessions, newest first.
#[utoipa::path(
    get,
    path = "/api/users/{id}/sessions",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 200, description = "Live sessions", body = Vec<SessionView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`)", body = ErrorBody),
        (status = 404, description = "No such user", body = ErrorBody),
    )
)]
pub(crate) async fn list_user_sessions(
    State(state): State<AppState>,
    RequireOwner(auth): RequireOwner,
    Path(id): Path<String>,
) -> Result<Json<Vec<SessionView>>, ApiError> {
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    users::by_id(&mut c, &id)
        .await?
        .ok_or_else(|| no_such("user"))?;
    sessions::list_for_user(&mut c, &id, now)
        .await?
        .into_iter()
        .map(|s| {
            let current = s.id == auth.session.id;
            SessionView::of(s, current)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Json)
}

/// Signs another user out everywhere. Not for yourself (use My account).
#[utoipa::path(
    delete,
    path = "/api/users/{id}/sessions",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 204, description = "Their sessions are revoked"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 404, description = "No such user", body = ErrorBody),
        (status = 409, description = "That is you", body = ErrorBody),
    )
)]
pub(crate) async fn revoke_user_sessions(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if id == auth.user.id {
        return Err(ApiError::conflict(
            "To sign out your own sessions, use My account.",
        ));
    }
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    users::by_id(&mut tx, &id)
        .await?
        .ok_or_else(|| no_such("user"))?;
    let count = sessions::revoke_all_for_user(&mut tx, &id, now).await?;
    record(
        &state,
        &mut tx,
        "user.sessions_revoked",
        &auth,
        &meta,
        &id,
        serde_json::json!({ "count": count }),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Makes a single-use invite link, valid for 48 hours. The link is returned
/// only in this response.
#[utoipa::path(
    post,
    path = "/api/invites",
    request_body = InviteCreate,
    responses(
        (status = 201, description = "The invite and its link", body = InviteCreated),
        (status = 400, description = "Bad role or email", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
    )
)]
pub(crate) async fn create_invite(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<InviteCreate>,
) -> Result<(StatusCode, Json<InviteCreated>), ApiError> {
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let (token, invite) = invites::create(
        &mut tx,
        body.role.into(),
        body.email.as_deref(),
        &auth.user.id,
        now,
    )
    .await?;
    record(
        &state,
        &mut tx,
        "invite.created",
        &auth,
        &meta,
        &invite.id,
        serde_json::json!({
            "role": invite.role.as_str(),
            "has_email": invite.email.is_some(),
        }),
    )
    .await?;
    commit(tx).await?;
    Ok((
        StatusCode::CREATED,
        Json(InviteCreated {
            link: invites::link(&state.config.public_url, &token).into(),
            role: invite.role.as_str().to_owned(),
            email: invite.email,
            expires_at: rfc3339(invite.expires_at)?,
            id: invite.id,
        }),
    ))
}

/// Open invites (not yet finished), newest first. Never includes the link.
#[utoipa::path(
    get,
    path = "/api/invites",
    responses(
        (status = 200, description = "The invites", body = Vec<InviteView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`)", body = ErrorBody),
    )
)]
pub(crate) async fn list_invites(
    State(state): State<AppState>,
    _owner: RequireOwner,
) -> Result<Json<Vec<InviteView>>, ApiError> {
    use aio_ops_auth::invites::InviteStatus;
    let now = now_unix(&*state.clock);
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let open = invites::list_open(&mut c).await?;
    // One lookup for every name, not two per invite.
    let ids: Vec<String> = open
        .iter()
        .flat_map(|i| i.user_id.iter().cloned().chain([i.created_by.clone()]))
        .collect();
    let names = users::names_by_ids(&mut c, &ids).await?;
    let mut out = Vec::new();
    for i in open {
        let claimed_by = i.user_id.as_ref().and_then(|uid| names.get(uid).cloned());
        let created_by = names.get(&i.created_by).cloned();
        out.push(InviteView {
            status: match i.status(now) {
                InviteStatus::Pending => "pending",
                InviteStatus::Claimed => "claimed",
                InviteStatus::Expired => "expired",
            }
            .to_owned(),
            role: i.role.as_str().to_owned(),
            created_at: rfc3339(i.created_at)?,
            expires_at: rfc3339(i.expires_at)?,
            id: i.id,
            email: i.email,
            claimed_by,
            created_by,
        });
    }
    Ok(Json(out))
}

/// Revokes an invite. If someone claimed it but has not finished, that
/// half-made account goes with it.
#[utoipa::path(
    delete,
    path = "/api/invites/{id}",
    params(("id" = String, Path, description = "Invite id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 404, description = "No such invite", body = ErrorBody),
    )
)]
pub(crate) async fn revoke_invite(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    if !invites::revoke(&mut tx, &id).await? {
        return Err(no_such("invite"));
    }
    record(
        &state,
        &mut tx,
        "invite.revoked",
        &auth,
        &meta,
        &id,
        serde_json::json!({}),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}
