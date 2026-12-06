//! The first-run setup API. Every route needs a valid `X-Setup-Token`; without
//! one the answer is the plain 404 of an unknown route.

use aio_ops_audit::AuditResult;
use aio_ops_auth::allowlist::{self, parse_entry};
use aio_ops_auth::setup::{self, AllowlistDecision};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{Role, User, passkeys, password, users};
use aio_ops_db::sqlx::SqliteConnection;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::extract::{ApiJson, ReqMeta, SetupToken};
use crate::flows::{
    self, EntryView, PasskeyChallenge, PasskeyFinishBody, PasskeyView, RecoveryCodes,
    TotpConfirmBody, TotpEnrolment,
};
use crate::routes::session::{SignedIn, sign_in_in};
use crate::util::{Tx, audit_in, commit, immediate, internal, looks_like_proxy};
use crate::{ApiError, AppState, ErrorBody};

/// Who the setup entries in the allowlist are attributed to.
const SETUP_ACTOR: &str = "setup";
const MAX_RANGES: usize = 64;

#[derive(Debug, Serialize, ToSchema)]
pub struct OwnerInfo {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
}

impl From<&User> for OwnerInfo {
    fn from(u: &User) -> Self {
        Self {
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            email: u.email.clone(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStateResponse {
    pub owner: Option<OwnerInfo>,
    pub passkeys: Vec<PasskeyView>,
    pub recovery_generated: bool,
    pub recovery_acknowledged: bool,
    pub kit_downloaded: bool,
    /// `allow_current`, `ranges` or `skipped`.
    pub allowlist_decision: Option<String>,
    pub password_set: bool,
    pub totp_enabled: bool,
    /// The address this request came from, as the server sees it.
    pub client_ip: String,
    /// True when `client_ip` is loopback or a trusted proxy: the proxy is not
    /// passing the visitor's address on, so "allow my address" would allow everyone.
    pub client_ip_is_proxy: bool,
    pub can_finish: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct OwnerBody {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyList {
    pub passkeys: Vec<PasskeyView>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AllowlistBody {
    /// `allow_current`, `ranges` or `skipped`.
    #[schema(value_type = String, example = "allow_current")]
    pub decision: AllowlistDecision,
    /// For `ranges`: addresses or CIDR ranges.
    pub ranges: Option<Vec<String>>,
    /// Set after the person has confirmed ranges that exclude their own address.
    pub confirm_self_block: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AllowlistEntries {
    pub entries: Vec<EntryView>,
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordBody {
    pub password: String,
}

fn incomplete(msg: &str) -> ApiError {
    ApiError::conflict(msg)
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

/// The owner created so far, if any.
async fn current_owner(state: &AppState) -> Result<Option<User>, ApiError> {
    let mut c = conn(state).await?;
    current_owner_in(&mut c).await
}

/// The owner as seen by the caller's connection, so a step inside a
/// transaction sees its own writes.
async fn current_owner_in(db: &mut SqliteConnection) -> Result<Option<User>, ApiError> {
    let st = setup::state(db).await?;
    match st.owner_user_id {
        Some(id) => Ok(users::by_id(db, &id).await?),
        None => Ok(None),
    }
}

async fn require_owner(state: &AppState) -> Result<User, ApiError> {
    current_owner(state)
        .await?
        .ok_or_else(|| ApiError::conflict("Create the owner account first."))
}

async fn record(
    state: &AppState,
    tx: &mut Tx,
    action: &str,
    owner: Option<&User>,
    meta: &ReqMeta,
    summary: serde_json::Value,
) -> Result<(), ApiError> {
    audit_in(
        state,
        tx,
        audit_ctx::entry(action, owner, meta, None, summary, AuditResult::Ok),
    )
    .await
}

/// Where the wizard stands.
#[utoipa::path(
    get,
    path = "/api/setup/state",
    responses(
        (status = 200, description = "Setup progress", body = SetupStateResponse),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn get_state(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
) -> Result<Json<SetupStateResponse>, ApiError> {
    let mut c = conn(&state).await?;
    let st = setup::state(&mut c).await?;
    let owner = match &st.owner_user_id {
        Some(id) => users::by_id(&mut c, id).await?,
        None => None,
    };
    let passkey_list = match &owner {
        Some(u) => passkeys::list(&mut c, &u.id).await?,
        None => Vec::new(),
    };
    let acknowledged = st.recovery_ack_at.is_some();
    let kit = st.kit_downloaded_at.is_some();
    let count = i64::try_from(passkey_list.len()).unwrap_or(i64::MAX);
    let can_finish = setup::missing_step(&st, count).is_none();
    Ok(Json(SetupStateResponse {
        owner: owner.as_ref().map(OwnerInfo::from),
        passkeys: PasskeyView::all(&passkey_list)?,
        recovery_generated: st.recovery_generated_at.is_some(),
        recovery_acknowledged: acknowledged,
        kit_downloaded: kit,
        allowlist_decision: st.allowlist_decision.map(|d| d.as_str().to_owned()),
        password_set: owner.as_ref().is_some_and(|u| u.has_password),
        totp_enabled: owner.as_ref().is_some_and(|u| u.totp_enabled),
        client_ip: meta.ip.to_string(),
        client_ip_is_proxy: looks_like_proxy(&state.config.trusted_proxies, meta.ip),
        can_finish,
    }))
}

fn clean_owner(body: &OwnerBody) -> Result<(String, Option<String>), ApiError> {
    let name = body.display_name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::validation("Enter a name of 1–64 characters."));
    }
    let email = body
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    if email.is_some_and(|e| e.len() > 254 || !e.contains('@')) {
        return Err(ApiError::validation(
            "Enter a valid email address, or leave it blank.",
        ));
    }
    Ok((name.to_owned(), email.map(str::to_owned)))
}

/// Creates the owner account, or rewrites its profile while setup is open.
#[utoipa::path(
    post,
    path = "/api/setup/owner",
    request_body = OwnerBody,
    responses(
        (status = 200, description = "The owner", body = OwnerInfo),
        (status = 400, description = "Invalid input", body = ErrorBody),
        (status = 409, description = "Username taken", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn owner(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<OwnerBody>,
) -> Result<Json<OwnerInfo>, ApiError> {
    let (display_name, email) = clean_owner(&body)?;
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    let st = setup::state(&mut tx).await?;
    let user = match st.owner_user_id {
        Some(id) => {
            users::set_profile(
                &mut tx,
                &id,
                &body.username,
                &display_name,
                email.as_deref(),
            )
            .await?
        }
        None => {
            let u = users::create(
                &mut tx,
                &body.username,
                &display_name,
                email.as_deref(),
                Role::Owner,
                now,
            )
            .await?;
            setup::set_owner(&mut tx, &u.id).await?;
            u
        }
    };
    record(
        &state,
        &mut tx,
        "setup.owner",
        Some(&user),
        &meta,
        serde_json::json!({ "username": user.username }),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(OwnerInfo::from(&user)))
}

/// Starts registering a passkey for the owner.
#[utoipa::path(
    post,
    path = "/api/setup/passkey/start",
    responses(
        (status = 200, description = "WebAuthn creation options", body = PasskeyChallenge),
        (status = 409, description = "No owner yet", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn passkey_start(
    State(state): State<AppState>,
    _token: SetupToken,
) -> Result<Json<PasskeyChallenge>, ApiError> {
    let owner = require_owner(&state).await?;
    Ok(Json(flows::passkey_register_start(&state, &owner).await?))
}

/// Finishes registering a passkey for the owner.
#[utoipa::path(
    post,
    path = "/api/setup/passkey/finish",
    request_body = PasskeyFinishBody,
    responses(
        (status = 200, description = "The owner's passkeys", body = PasskeyList),
        (status = 401, description = "The browser's answer did not verify", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn passkey_finish(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasskeyFinishBody>,
) -> Result<Json<PasskeyList>, ApiError> {
    let owner = require_owner(&state).await?;
    // The challenge is consumed in a committed step of its own, before the
    // transaction: a rollback must not make it replayable.
    let verified = flows::passkey_register_verify(&state, &owner.id, &body).await?;
    let mut tx = immediate(&state).await?;
    let added = flows::passkey_register_finish_in(
        &state,
        &mut tx,
        &owner.id,
        verified,
        body.name.as_deref(),
    )
    .await?;
    let list = passkeys::list(&mut tx, &owner.id).await?;
    record(
        &state,
        &mut tx,
        "setup.passkey",
        Some(&owner),
        &meta,
        serde_json::json!({ "name": added.name }),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(PasskeyList {
        passkeys: PasskeyView::all(&list)?,
    }))
}

/// Generates the recovery codes; allowed until setup finishes. A new set voids
/// the old one and clears the acknowledgement and kit download (P21).
#[utoipa::path(
    post,
    path = "/api/setup/recovery/generate",
    responses(
        (status = 200, description = "Ten new codes, shown once", body = RecoveryCodes),
        (status = 409, description = "No owner yet", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn recovery_generate(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let owner = require_owner(&state).await?;
    let now = now_unix(&*state.clock);
    // The reset and the swap commit together, and only while setup is open.
    let mut tx = immediate(&state).await?;
    if setup::is_complete(&mut tx).await? {
        return Err(ApiError::not_found());
    }
    setup::mark_recovery_generated(&mut tx, now).await?;
    let codes = flows::recovery_new_set_in(&state, &mut tx, &owner.id).await?;
    record(
        &state,
        &mut tx,
        "setup.recovery_generated",
        Some(&owner),
        &meta,
        serde_json::json!({ "count": codes.codes.len() }),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(codes))
}

/// The person confirms they saved the codes.
#[utoipa::path(
    post,
    path = "/api/setup/recovery/ack",
    responses(
        (status = 204, description = "Acknowledged"),
        (status = 409, description = "Codes were not generated yet", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn recovery_ack(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
) -> Result<StatusCode, ApiError> {
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    if !setup::ack_recovery(&mut tx, now).await? {
        return Err(ApiError::conflict("Generate your recovery codes first."));
    }
    let owner = current_owner_in(&mut tx).await?;
    record(
        &state,
        &mut tx,
        "setup.recovery_acknowledged",
        owner.as_ref(),
        &meta,
        serde_json::json!({}),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The person downloaded the recovery kit.
#[utoipa::path(
    post,
    path = "/api/setup/recovery/kit-downloaded",
    responses(
        (status = 204, description = "Recorded"),
        (status = 409, description = "Codes were not acknowledged yet", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn kit_downloaded(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
) -> Result<StatusCode, ApiError> {
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    if !setup::mark_kit_downloaded(&mut tx, now).await? {
        return Err(ApiError::conflict(
            "Confirm you saved your recovery codes first.",
        ));
    }
    let owner = current_owner_in(&mut tx).await?;
    record(
        &state,
        &mut tx,
        "setup.kit_downloaded",
        owner.as_ref(),
        &meta,
        serde_json::json!({}),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn ranges_for(body: &AllowlistBody, meta: &ReqMeta) -> Result<Vec<IpNet>, ApiError> {
    match body.decision {
        // The address the server saw, never one the client sent.
        AllowlistDecision::AllowCurrent => Ok(vec![IpNet::from(meta.ip.to_canonical())]),
        AllowlistDecision::Skipped => Ok(Vec::new()),
        AllowlistDecision::Ranges => {
            let raw = body.ranges.as_deref().unwrap_or_default();
            if raw.is_empty() || raw.len() > MAX_RANGES {
                return Err(ApiError::validation(format!(
                    "Add between 1 and {MAX_RANGES} addresses or ranges."
                )));
            }
            let mut nets = Vec::new();
            for r in raw {
                let net = parse_entry(r)?;
                if !nets.contains(&net) {
                    nets.push(net);
                }
            }
            Ok(nets)
        }
    }
}

/// Records the allowlist decision. Posting again replaces the earlier setup entries.
#[utoipa::path(
    post,
    path = "/api/setup/allowlist",
    request_body = AllowlistBody,
    responses(
        (status = 200, description = "The allowlist after the change", body = AllowlistEntries),
        (status = 400, description = "Invalid range", body = ErrorBody),
        (status = 409, description = "The ranges exclude the caller and were not confirmed (code `self_block`)", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn set_allowlist(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<AllowlistBody>,
) -> Result<Json<AllowlistEntries>, ApiError> {
    let nets = ranges_for(&body, &meta)?;
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    allowlist::remove_created_by(&mut tx, SETUP_ACTOR).await?;
    for net in nets {
        allowlist::add(&mut tx, net, None, SETUP_ACTOR, now).await?;
    }
    let entries = allowlist::list(&mut tx).await?;
    if allowlist::would_block(&entries, meta.ip) && body.confirm_self_block != Some(true) {
        // Dropping `tx` rolls the whole change back.
        return Err(ApiError::self_block(format!(
            "These ranges don't include your current IP address ({}). You would be locked out.",
            meta.ip
        )));
    }
    setup::set_allowlist_decision(&mut tx, body.decision).await?;
    let owner = current_owner_in(&mut tx).await?;
    record(
        &state,
        &mut tx,
        "setup.allowlist",
        owner.as_ref(),
        &meta,
        serde_json::json!({ "decision": body.decision.as_str(), "entries": entries.len() }),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(AllowlistEntries {
        entries: EntryView::all(&entries)?,
    }))
}

/// Sets the owner's password (the optional second sign-in method).
#[utoipa::path(
    post,
    path = "/api/setup/password",
    request_body = PasswordBody,
    responses(
        (status = 204, description = "Password set"),
        (status = 400, description = "Too short or too long", body = ErrorBody),
        (status = 409, description = "No owner yet", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn set_password(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<PasswordBody>,
) -> Result<StatusCode, ApiError> {
    let owner = require_owner(&state).await?;
    password::validate(&body.password)?;
    let phc = state.passwords.hash(&body.password).await?;
    let mut tx = immediate(&state).await?;
    users::set_password_hash(&mut tx, &owner.id, Some(&phc)).await?;
    record(
        &state,
        &mut tx,
        "setup.password",
        Some(&owner),
        &meta,
        serde_json::json!({}),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts an authenticator-app enrolment for the owner.
#[utoipa::path(
    post,
    path = "/api/setup/totp/start",
    responses(
        (status = 200, description = "The seed, shown once", body = TotpEnrolment),
        (status = 409, description = "No owner yet", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn totp_start(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
) -> Result<Json<TotpEnrolment>, ApiError> {
    let owner = require_owner(&state).await?;
    let mut tx = immediate(&state).await?;
    let started = flows::totp_start_in(&state, &mut tx, &owner.id).await?;
    record(
        &state,
        &mut tx,
        "setup.totp_started",
        Some(&owner),
        &meta,
        serde_json::json!({}),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(started))
}

/// Confirms the authenticator app with a code.
#[utoipa::path(
    post,
    path = "/api/setup/totp/confirm",
    request_body = TotpConfirmBody,
    responses(
        (status = 204, description = "Authenticator app enabled"),
        (status = 401, description = "That didn't match", body = ErrorBody),
        (status = 404, description = "Setup is closed, the token is wrong or the enrolment expired", body = ErrorBody),
    )
)]
pub(crate) async fn totp_confirm(
    State(state): State<AppState>,
    _token: SetupToken,
    meta: ReqMeta,
    ApiJson(body): ApiJson<TotpConfirmBody>,
) -> Result<StatusCode, ApiError> {
    let owner = require_owner(&state).await?;
    let mut tx = immediate(&state).await?;
    flows::totp_confirm_in(&state, &mut tx, &owner.id, body).await?;
    record(
        &state,
        &mut tx,
        "setup.totp_enabled",
        Some(&owner),
        &meta,
        serde_json::json!({}),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends setup and signs the owner in. Exactly one concurrent caller succeeds.
#[utoipa::path(
    post,
    path = "/api/setup/finish",
    responses(
        (status = 200, description = "Signed in as the owner", body = SignedIn),
        (status = 409, description = "A step is missing (code `conflict`)", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn finish(
    State(state): State<AppState>,
    token: SetupToken,
    meta: ReqMeta,
    jar: CookieJar,
) -> Result<(CookieJar, Json<SignedIn>), ApiError> {
    let (st, owner) = {
        let mut c = conn(&state).await?;
        let st = setup::state(&mut c).await?;
        let owner = match &st.owner_user_id {
            Some(id) => users::by_id(&mut c, id).await?,
            None => None,
        };
        (st, owner)
    };
    let count = match &owner {
        Some(u) => {
            let mut c = conn(&state).await?;
            passkeys::count(&mut c, &u.id).await?
        }
        None => 0,
    };
    if let Some(msg) = setup::missing_step(&st, count) {
        return Err(incomplete(msg));
    }
    let owner = owner.ok_or_else(|| incomplete("Create the owner account first."))?;
    let now = now_unix(&*state.clock);
    // `complete_in` re-checks every step inside this transaction; the check
    // above only picks the message. A step undone in between loses here, as a
    // 404 (dropping `tx` rolls back). Closing setup, its audit row and the
    // owner's session commit together, so a failed sign-in leaves setup open.
    let mut tx = immediate(&state).await?;
    if !setup::complete_in(&mut tx, &token.0, now).await? {
        return Err(ApiError::not_found());
    }
    record(
        &state,
        &mut tx,
        "setup.completed",
        Some(&owner),
        &meta,
        serde_json::json!({ "allowlist": st.allowlist_decision.map(AllowlistDecision::as_str) }),
    )
    .await?;
    let (session_token, signed_in) =
        sign_in_in(&state, &mut tx, &owner, &meta, &jar, "setup").await?;
    commit(tx).await?;
    crate::signals::signed_in(&state, &owner.id, &meta);
    Ok((
        jar.add(crate::cookies::session_cookie(&session_token)),
        Json(signed_in),
    ))
}
