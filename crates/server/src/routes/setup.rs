//! The first-run setup API. Every route needs a valid `X-Setup-Token`; without
//! one the answer is the plain 404 of an unknown route.

use aio_ops_audit::AuditResult;
use aio_ops_auth::setup;
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{Role, User, passkeys, users};
use aio_ops_db::sqlx::SqliteConnection;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::extract::{ApiJson, ReqMeta, SetupToken};
use crate::flows::{self, PasskeyChallenge, PasskeyFinishBody, PasskeyView, RecoveryCodes};
use crate::routes::session::{SignedIn, sign_in_in};
use crate::util::{Tx, audit_in, commit, immediate, internal, looks_like_proxy};
use crate::{ApiError, AppState, ErrorBody};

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
    /// The address this request came from, as the server sees it.
    pub client_ip: String,
    /// True when `client_ip` is loopback or a trusted proxy: the proxy is not
    /// passing the visitor's address on, so finishing saves no setup IP.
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

/// The owner is signed in; `setup_ip` is the address saved for the IP layer
/// (`null` when the request came through a proxy that hid it).
#[derive(Debug, Serialize, ToSchema)]
pub struct SetupFinished {
    #[serde(flatten)]
    pub signed_in: SignedIn,
    #[schema(required = true)]
    pub setup_ip: Option<String>,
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
    let can_finish = match &owner {
        Some(u) => setup::can_finish(&mut c, &u.id).await?,
        None => false,
    };
    Ok(Json(SetupStateResponse {
        owner: owner.as_ref().map(OwnerInfo::from),
        passkeys: PasskeyView::all(&passkey_list)?,
        recovery_generated: st.recovery_generated_at.is_some(),
        recovery_acknowledged: acknowledged,
        kit_downloaded: kit,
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
    // The token check ran before the lock; a finish that committed since then
    // closes setup for this request too.
    if setup::is_complete(&mut tx).await? {
        return Err(ApiError::not_found());
    }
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
    if setup::is_complete(&mut tx).await? {
        return Err(ApiError::not_found());
    }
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

/// Ends setup and signs the owner in. Exactly one concurrent caller succeeds.
/// Unless the request came through a proxy that hid the visitor's address, the
/// address is saved in `settings['access.setup_ip']` for when the IP layer is
/// turned on; no allowlist row is written and the layer stays off (spec §6).
#[utoipa::path(
    post,
    path = "/api/setup/finish",
    responses(
        (status = 200, description = "Signed in as the owner", body = SetupFinished),
        (status = 409, description = "A step is missing (code `conflict`)", body = ErrorBody),
        (status = 404, description = "Setup is closed or the token is wrong", body = ErrorBody),
    )
)]
pub(crate) async fn finish(
    State(state): State<AppState>,
    token: SetupToken,
    meta: ReqMeta,
    jar: CookieJar,
) -> Result<(CookieJar, Json<SetupFinished>), ApiError> {
    let owner = {
        let mut c = conn(&state).await?;
        let st = setup::state(&mut c).await?;
        let owner = match &st.owner_user_id {
            Some(id) => users::by_id(&mut c, id).await?,
            None => None,
        };
        let owner = owner.ok_or_else(|| incomplete("Create the owner account first."))?;
        if !setup::can_finish(&mut c, &owner.id).await? {
            let count = passkeys::count(&mut c, &owner.id).await?;
            let msg = setup::missing_step(&st, count).unwrap_or("Finish the earlier steps first.");
            return Err(incomplete(msg));
        }
        owner
    };
    let now = now_unix(&*state.clock);
    let setup_ip =
        (!looks_like_proxy(&state.config.trusted_proxies, meta.ip)).then(|| meta.ip.to_canonical());
    // `complete_in` re-checks every step inside this transaction; the check
    // above only picks the message. A step undone in between loses here, as a
    // 404 (dropping `tx` rolls back). Closing setup, the setup IP, its audit
    // row and the owner's session commit together, so a failed sign-in leaves
    // setup open.
    let mut tx = immediate(&state).await?;
    if !setup::complete_in(&mut tx, &token.0, now).await? {
        return Err(ApiError::not_found());
    }
    if let Some(ip) = setup_ip {
        setup::save_setup_ip(&mut tx, ip, now).await?;
    }
    record(
        &state,
        &mut tx,
        "setup.completed",
        Some(&owner),
        &meta,
        serde_json::json!({ "setup_ip_saved": setup_ip.is_some() }),
    )
    .await?;
    let (session_token, signed_in) =
        sign_in_in(&state, &mut tx, &owner, &meta, &jar, "setup").await?;
    commit(tx).await?;
    crate::signals::signed_in(&state, &owner.id, &meta);
    Ok((
        jar.add(crate::cookies::session_cookie(&session_token)),
        Json(SetupFinished {
            signed_in,
            setup_ip: setup_ip.map(|ip| ip.to_string()),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use aio_ops_audit::LocalKey;
    use aio_ops_core::{Config, SystemClock};
    use aio_ops_db::sqlx;
    use axum::response::IntoResponse;
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

    use super::*;

    struct Fixture {
        _dir: tempfile::TempDir,
        state: AppState,
        meta: ReqMeta,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let config = Config {
            public_url: "https://ops.example.com".parse().unwrap(),
            data_dir: dir.path().to_owned(),
            ..Config::default()
        };
        let state = AppState::new(config, db, key, Arc::new(SystemClock)).unwrap();
        let meta = ReqMeta {
            ip: "203.0.113.5".parse::<IpAddr>().unwrap(),
            user_agent: None,
        };
        Fixture {
            _dir: dir,
            state,
            meta,
        }
    }

    fn owner_body() -> OwnerBody {
        OwnerBody {
            username: "owner".to_owned(),
            display_name: "Owner".to_owned(),
            email: None,
        }
    }

    /// Stamps setup complete behind the handlers' backs, as a finish that
    /// committed after the token extractor ran would.
    async fn close_setup(state: &AppState) {
        sqlx::query("UPDATE setup_state SET completed_at = 1 WHERE id = 1")
            .execute(&state.db)
            .await
            .unwrap();
    }

    fn status_of(r: Result<impl IntoResponse, ApiError>) -> StatusCode {
        match r {
            Ok(v) => v.into_response().status(),
            Err(e) => e.into_response().status(),
        }
    }

    #[tokio::test]
    async fn owner_refuses_once_setup_is_complete() {
        let f = fixture().await;
        close_setup(&f.state).await;
        let r = owner(
            State(f.state.clone()),
            SetupToken("past-the-extractor".to_owned()),
            f.meta.clone(),
            ApiJson(owner_body()),
        )
        .await;
        assert_eq!(status_of(r), StatusCode::NOT_FOUND);
        let mut c = f.state.db.acquire().await.unwrap();
        assert!(setup::state(&mut c).await.unwrap().owner_user_id.is_none());
    }

    #[tokio::test]
    async fn passkey_finish_refuses_once_setup_is_complete() {
        let f = fixture().await;
        let r = owner(
            State(f.state.clone()),
            SetupToken("t".to_owned()),
            f.meta.clone(),
            ApiJson(owner_body()),
        )
        .await;
        assert_eq!(status_of(r), StatusCode::OK);
        let user = require_owner(&f.state).await.unwrap();
        let challenge = flows::passkey_register_start(&f.state, &user)
            .await
            .unwrap();
        let mut key = SoftPasskey::new(true);
        let credential = key
            .do_registration(f.state.config.public_url.clone(), challenge.options)
            .unwrap();
        close_setup(&f.state).await;
        let r = passkey_finish(
            State(f.state.clone()),
            SetupToken("past-the-extractor".to_owned()),
            f.meta.clone(),
            ApiJson(PasskeyFinishBody {
                challenge_id: challenge.challenge_id,
                credential,
                name: None,
            }),
        )
        .await;
        assert_eq!(status_of(r), StatusCode::NOT_FOUND);
        let mut c = f.state.db.acquire().await.unwrap();
        assert!(passkeys::list(&mut c, &user.id).await.unwrap().is_empty());
    }
}
