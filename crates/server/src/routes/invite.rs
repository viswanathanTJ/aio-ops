//! Accepting an invite. Every route needs the invite's token in
//! `X-Invite-Token`: a wrong or used one is the plain 404 of an unknown route,
//! an expired one is 410. Claiming creates the invitee disabled; finishing
//! enables them, issues their recovery codes and signs them in, in one
//! transaction.

use aio_ops_audit::AuditResult;
use aio_ops_auth::guards::{self, Factors};
use aio_ops_auth::invites::{self, ClaimState};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{passkeys, password, settings, users};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::extract::{ApiJson, ClaimedInvite, InviteToken, ReqMeta};
use crate::flows::{
    self, PasskeyChallenge, PasskeyFinishBody, PasskeyView, TotpConfirmBody, TotpEnrolment,
};
use crate::routes::session::{SignedIn, sign_in_in};
use crate::routes::settings::AuthMethods;
use crate::util::{Tx, audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// What an invitee has set up so far.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClaimedView {
    pub username: String,
    pub display_name: String,
    pub passkeys: Vec<PasskeyView>,
    pub has_password: bool,
    pub totp_enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InviteInfo {
    /// `operator` or `viewer`.
    pub role: String,
    pub email: Option<String>,
    /// RFC 3339.
    pub expires_at: String,
    /// The sign-in methods that are turned on.
    pub methods: AuthMethods,
    /// Set once a username has been chosen.
    pub claimed: Option<ClaimedView>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct InviteClaim {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct InvitePassword {
    pub password: String,
}

/// The end of acceptance: the new session's answer and the recovery codes,
/// which are shown once.
#[derive(Serialize, ToSchema)]
pub struct InviteFinished {
    pub signed_in: SignedIn,
    /// Ten codes, `XXXXX-XXXXX`.
    pub recovery_codes: Vec<String>,
}

impl std::fmt::Debug for InviteFinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteFinished")
            .field("signed_in", &self.signed_in)
            .field(
                "recovery_codes",
                &format_args!("[{} redacted]", self.recovery_codes.len()),
            )
            .finish()
    }
}

async fn conn(
    state: &AppState,
) -> Result<aio_ops_db::sqlx::pool::PoolConnection<aio_ops_db::sqlx::Sqlite>, ApiError> {
    state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))
}

async fn pending_user(state: &AppState, user_id: &str) -> Result<aio_ops_auth::User, ApiError> {
    let mut c = conn(state).await?;
    users::by_id(&mut c, user_id)
        .await?
        .ok_or_else(ApiError::not_found)
}

async fn claimed_view(
    db: &mut aio_ops_db::sqlx::SqliteConnection,
    user_id: &str,
) -> Result<ClaimedView, ApiError> {
    let user = users::by_id(db, user_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let list = passkeys::list(db, user_id).await?;
    Ok(ClaimedView {
        username: user.username,
        display_name: user.display_name,
        passkeys: PasskeyView::all(&list)?,
        has_password: user.has_password,
        totp_enabled: user.totp_enabled,
    })
}

/// The extractor read the invite on its own connection. Inside the write
/// transaction, check it is still claimed by this user, unused and in date:
/// it may have been revoked, finished or run out while this request waited.
async fn still_claimed(
    state: &AppState,
    tx: &mut Tx,
    claimed: &ClaimedInvite,
) -> Result<(), ApiError> {
    let now = now_unix(&*state.clock);
    match invites::claim_state(tx, &claimed.invite.id, &claimed.user_id, now).await? {
        ClaimState::Live => Ok(()),
        ClaimState::Expired => Err(ApiError::expired(invites::EXPIRED)),
        ClaimState::Gone => Err(ApiError::not_found()),
    }
}

/// Invite credential rows are anonymous (the link is the credential) and
/// target the pending user.
async fn record_credential(
    state: &AppState,
    tx: &mut Tx,
    action: &str,
    meta: &ReqMeta,
    user_id: &str,
) -> Result<(), ApiError> {
    audit_in(
        state,
        tx,
        audit_ctx::entry(
            action,
            None,
            meta,
            Some(user_id.to_owned()),
            serde_json::json!({ "via": "invite" }),
            AuditResult::Ok,
        ),
    )
    .await
}

/// What the invite is for and what the invitee has done so far.
#[utoipa::path(
    get,
    path = "/api/invite/info",
    responses(
        (status = 200, description = "The invite", body = InviteInfo),
        (status = 404, description = "The link is wrong or used", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_info(
    State(state): State<AppState>,
    InviteToken { invite }: InviteToken,
) -> Result<Json<InviteInfo>, ApiError> {
    let mut c = conn(&state).await?;
    let methods = settings::auth_methods(&mut c).await?;
    let claimed = match &invite.user_id {
        Some(id) => Some(claimed_view(&mut c, id).await?),
        None => None,
    };
    Ok(Json(InviteInfo {
        role: invite.role.as_str().to_owned(),
        email: invite.email,
        expires_at: rfc3339(invite.expires_at)?,
        methods: methods.into(),
        claimed,
    }))
}

fn clean_display_name(raw: &str) -> Result<&str, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::validation("Enter a name of 1–64 characters."));
    }
    Ok(name)
}

/// Chooses the username. Creates the user, disabled, and binds the invite to them.
#[utoipa::path(
    post,
    path = "/api/invite/claim",
    request_body = InviteClaim,
    responses(
        (status = 201, description = "The pending account", body = ClaimedView),
        (status = 400, description = "Invalid input", body = ErrorBody),
        (status = 404, description = "The link is wrong or used", body = ErrorBody),
        (status = 409, description = "Username taken, or the invite is already claimed", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_claim(
    State(state): State<AppState>,
    InviteToken { invite }: InviteToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<InviteClaim>,
) -> Result<(StatusCode, Json<ClaimedView>), ApiError> {
    let display_name = clean_display_name(&body.display_name)?;
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    let user = invites::claim(
        &mut tx,
        &invite.id,
        &body.username,
        display_name,
        body.email.as_deref(),
        now,
    )
    .await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "invite.claimed",
            None,
            &meta,
            Some(user.id.clone()),
            serde_json::json!({
                "invite_id": invite.id,
                "username": user.username,
                "role": invite.role.as_str(),
            }),
            AuditResult::Ok,
        ),
    )
    .await?;
    let view = claimed_view(&mut tx, &user.id).await?;
    commit(tx).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Starts registering a passkey for the invitee.
#[utoipa::path(
    post,
    path = "/api/invite/passkey/start",
    responses(
        (status = 200, description = "WebAuthn creation options", body = PasskeyChallenge),
        (status = 404, description = "The link is wrong or used", body = ErrorBody),
        (status = 409, description = "No username chosen yet", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_passkey_start(
    State(state): State<AppState>,
    claimed: ClaimedInvite,
) -> Result<Json<PasskeyChallenge>, ApiError> {
    let user = pending_user(&state, &claimed.user_id).await?;
    Ok(Json(flows::passkey_register_start(&state, &user).await?))
}

/// Finishes registering a passkey for the invitee.
#[utoipa::path(
    post,
    path = "/api/invite/passkey/finish",
    request_body = PasskeyFinishBody,
    responses(
        (status = 200, description = "The passkey", body = PasskeyView),
        (status = 401, description = "The browser's answer did not verify", body = ErrorBody),
        (status = 404, description = "The link is wrong or used", body = ErrorBody),
        (status = 409, description = "No username chosen yet", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_passkey_finish(
    State(state): State<AppState>,
    claimed: ClaimedInvite,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasskeyFinishBody>,
) -> Result<Json<PasskeyView>, ApiError> {
    // The challenge is consumed in a committed step of its own, before the
    // transaction: a rollback must not make it replayable.
    let verified = flows::passkey_register_verify(&state, &claimed.user_id, &body).await?;
    let mut tx = immediate(&state).await?;
    still_claimed(&state, &mut tx, &claimed).await?;
    let added = flows::passkey_register_finish_in(
        &state,
        &mut tx,
        &claimed.user_id,
        verified,
        body.name.as_deref(),
    )
    .await?;
    record_credential(&state, &mut tx, "passkey.added", &meta, &claimed.user_id).await?;
    commit(tx).await?;
    Ok(Json(added))
}

/// Sets the invitee's password (a first step; it needs an authenticator app too).
#[utoipa::path(
    post,
    path = "/api/invite/password",
    request_body = InvitePassword,
    responses(
        (status = 204, description = "Password set"),
        (status = 400, description = "Too short or too long", body = ErrorBody),
        (status = 404, description = "The link is wrong or used", body = ErrorBody),
        (status = 409, description = "No username chosen yet", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_set_password(
    State(state): State<AppState>,
    claimed: ClaimedInvite,
    meta: ReqMeta,
    ApiJson(body): ApiJson<InvitePassword>,
) -> Result<StatusCode, ApiError> {
    password::validate(&body.password)?;
    let phc = state.passwords.hash(&body.password).await?;
    let mut tx = immediate(&state).await?;
    still_claimed(&state, &mut tx, &claimed).await?;
    users::set_password_hash(&mut tx, &claimed.user_id, Some(&phc)).await?;
    record_credential(&state, &mut tx, "password.set", &meta, &claimed.user_id).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts an authenticator-app enrolment for the invitee.
#[utoipa::path(
    post,
    path = "/api/invite/totp/start",
    responses(
        (status = 200, description = "The seed, shown once", body = TotpEnrolment),
        (status = 404, description = "The link is wrong or used", body = ErrorBody),
        (status = 409, description = "No username chosen yet", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_totp_start(
    State(state): State<AppState>,
    claimed: ClaimedInvite,
) -> Result<Json<TotpEnrolment>, ApiError> {
    let mut tx = immediate(&state).await?;
    still_claimed(&state, &mut tx, &claimed).await?;
    let started = flows::totp_start_in(&state, &mut tx, &claimed.user_id).await?;
    commit(tx).await?;
    Ok(Json(started))
}

/// Confirms the invitee's authenticator app with a code.
#[utoipa::path(
    post,
    path = "/api/invite/totp/confirm",
    request_body = TotpConfirmBody,
    responses(
        (status = 204, description = "Authenticator app enabled"),
        (status = 401, description = "That didn't match", body = ErrorBody),
        (status = 404, description = "The link is wrong or used, or the enrolment expired", body = ErrorBody),
        (status = 409, description = "No username chosen yet", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_totp_confirm(
    State(state): State<AppState>,
    claimed: ClaimedInvite,
    meta: ReqMeta,
    ApiJson(body): ApiJson<TotpConfirmBody>,
) -> Result<StatusCode, ApiError> {
    let mut tx = immediate(&state).await?;
    still_claimed(&state, &mut tx, &claimed).await?;
    flows::totp_confirm_in(&state, &mut tx, &claimed.user_id, body).await?;
    record_credential(&state, &mut tx, "totp.enabled", &meta, &claimed.user_id).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends acceptance: needs a usable way to sign in, enables the account, issues
/// ten recovery codes (shown once), spends the invite and signs the user in.
/// One transaction, so the codes cannot be lost to a failure after the invite
/// is spent. Exactly one concurrent caller succeeds.
#[utoipa::path(
    post,
    path = "/api/invite/finish",
    responses(
        (status = 200, description = "Signed in, with the recovery codes", body = InviteFinished),
        (status = 404, description = "The link is wrong or used, including losing a race with a concurrent finisher", body = ErrorBody),
        (status = 409, description = "No usable sign-in method yet", body = ErrorBody),
        (status = 410, description = "The invite has expired (code `expired`)", body = ErrorBody),
    )
)]
pub(crate) async fn invite_finish(
    State(state): State<AppState>,
    claimed: ClaimedInvite,
    meta: ReqMeta,
    jar: CookieJar,
) -> Result<(CookieJar, Json<InviteFinished>), ApiError> {
    let mut tx = immediate(&state).await?;
    still_claimed(&state, &mut tx, &claimed).await?;
    // Read after the lock: the wait may have been long.
    let now = now_unix(&*state.clock);
    let methods = settings::auth_methods(&mut tx).await?;
    let factors: Factors = guards::factors(&mut tx, &claimed.user_id).await?;
    if !guards::usable(methods, factors) {
        return Err(ApiError::conflict(
            "Add a passkey, or a password and an authenticator app, before finishing.",
        ));
    }
    let codes = flows::recovery_new_set_in(&state, &mut tx, &claimed.user_id).await?;
    // A concurrent finisher that spent the invite first makes this a 404 (a used invite is gone).
    let user = invites::complete(&mut tx, &claimed.invite.id, now).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "invite.accepted",
            Some(&user),
            &meta,
            Some(claimed.invite.id.clone()),
            serde_json::json!({
                "username": user.username,
                "role": user.role.as_str(),
            }),
            AuditResult::Ok,
        ),
    )
    .await?;
    let (session_token, signed_in) =
        sign_in_in(&state, &mut tx, &user, &meta, &jar, "invite").await?;
    commit(tx).await?;
    crate::signals::signed_in(&state, &user.id, &meta);
    Ok((
        jar.add(crate::cookies::session_cookie(&session_token)),
        Json(InviteFinished {
            signed_in,
            recovery_codes: codes.codes,
        }),
    ))
}
