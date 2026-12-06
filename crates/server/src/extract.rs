//! Request extractors: client metadata and the signed-in session.

use std::net::IpAddr;

use aio_ops_auth::invites::{self, Invite, Lookup};
use aio_ops_auth::sessions::{self, Session, StepUp};
use aio_ops_auth::{Role, User, allowlist, enrol, setup, token::now_unix, users};
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::header::USER_AGENT;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;

use crate::cookies::SESSION_COOKIE;
use crate::middleware::{ClientIp, audit_blocked, snapshot};
use crate::{ApiError, AppState};

/// Where a request came from.
#[derive(Debug, Clone)]
pub struct ReqMeta {
    pub ip: IpAddr,
    pub user_agent: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for ReqMeta {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        // The client-IP layer always runs first; its absence is a wiring bug.
        let Some(ClientIp(ip)) = parts.extensions.get::<ClientIp>().copied() else {
            tracing::error!("request without a resolved client ip");
            return Err(ApiError::internal());
        };
        let user_agent = parts
            .headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(Self { ip, user_agent })
    }
}

/// A signed-in user: the live session, its user and the cookie's token.
#[derive(Clone)]
pub struct AuthSession {
    pub session: Session,
    pub user: User,
    pub token: String,
}

impl std::fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSession")
            .field("session", &self.session)
            .field("user", &self.user)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// The live session for the request's cookie, if any.
pub(crate) async fn live_session(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<(String, Session)>, ApiError> {
    let Some(token) = jar.get(SESSION_COOKIE).map(|c| c.value().to_owned()) else {
        return Ok(None);
    };
    let now = now_unix(&*state.clock);
    let mut c = state.db.acquire().await.map_err(|e| {
        tracing::error!(error = %e, "cannot get a database connection");
        ApiError::internal()
    })?;
    let session = sessions::lookup(&mut c, &token, now).await?;
    Ok(session.map(|s| (token, s)))
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some((token, session)) = live_session(state, &jar).await? else {
            return Err(ApiError::unauthorized());
        };
        let mut c = state.db.acquire().await.map_err(|e| {
            tracing::error!(error = %e, "cannot get a database connection");
            ApiError::internal()
        })?;
        let user = users::by_id(&mut c, &session.user_id)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        Ok(Self {
            session,
            user,
            token,
        })
    }
}

/// Refuses sensitive actions from an unlisted address when the allowlist only
/// guards those (the whole-panel scope is enforced by the middleware). A
/// refusal is audited as `access.blocked`, throttled per address.
pub(crate) async fn sensitive_ip_gate(state: &AppState, meta: &ReqMeta) -> Result<(), ApiError> {
    let snap = snapshot(state).await?;
    if allowlist::permits(&snap, meta.ip, true) {
        return Ok(());
    }
    audit_blocked(state, meta, "sensitive_only").await;
    Err(ApiError::ip_blocked())
}

/// A signed-in user on an address the allowlist lets act on sensitive
/// endpoints. Checks the address before the session, in the order
/// [`RequireSudo`] does, so an unlisted address learns nothing about sessions.
#[derive(Debug, Clone)]
pub struct GatedSession(pub AuthSession);

impl FromRequestParts<AppState> for GatedSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let meta = ReqMeta::from_request_parts(parts, state).await?;
        sensitive_ip_gate(state, &meta).await?;
        Ok(Self(AuthSession::from_request_parts(parts, state).await?))
    }
}

/// A signed-in user whose session recently re-authenticated (sudo).
#[derive(Debug, Clone)]
pub struct RequireSudo(pub AuthSession);

impl FromRequestParts<AppState> for RequireSudo {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let meta = ReqMeta::from_request_parts(parts, state).await?;
        sensitive_ip_gate(state, &meta).await?;
        let auth = AuthSession::from_request_parts(parts, state).await?;
        if auth.session.has(StepUp::Sudo, now_unix(&*state.clock)) {
            Ok(Self(auth))
        } else {
            Err(ApiError::sudo_required())
        }
    }
}

/// A signed-in user with the owner role.
#[derive(Debug, Clone)]
pub struct RequireOwner(pub AuthSession);

impl FromRequestParts<AppState> for RequireOwner {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let auth = AuthSession::from_request_parts(parts, state).await?;
        if auth.user.role == Role::Owner {
            Ok(Self(auth))
        } else {
            Err(ApiError::forbidden("Only an owner can do this."))
        }
    }
}

/// An owner whose session holds a sudo window: the gate for actions on other
/// users, the allowlist and the sign-in settings. The checks run in a fixed
/// order, IP gate, session, role, sudo, so a non-owner always gets `forbidden`
/// and is never asked to confirm with sudo (C8).
#[derive(Debug, Clone)]
pub struct RequireOwnerSudo(pub AuthSession);

impl FromRequestParts<AppState> for RequireOwnerSudo {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let meta = ReqMeta::from_request_parts(parts, state).await?;
        sensitive_ip_gate(state, &meta).await?;
        let auth = AuthSession::from_request_parts(parts, state).await?;
        if auth.user.role != Role::Owner {
            return Err(ApiError::forbidden("Only an owner can do this."));
        }
        if auth.session.has(StepUp::Sudo, now_unix(&*state.clock)) {
            Ok(Self(auth))
        } else {
            Err(ApiError::sudo_required())
        }
    }
}

/// The value of header `name`, or the 404 of an unknown route when it is
/// missing or not text.
fn token_header<'a>(parts: &'a Parts, name: &str) -> Result<&'a str, ApiError> {
    parts
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(ApiError::not_found)
}

/// A request that carries a valid `X-Setup-Token`. Anything else is the same
/// 404 an unknown route gives, so a probe cannot tell setup is open.
#[derive(Clone)]
pub struct SetupToken(pub String);

pub const SETUP_TOKEN_HEADER: &str = "x-setup-token";

impl FromRequestParts<AppState> for SetupToken {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = token_header(parts, SETUP_TOKEN_HEADER)?;
        let now = now_unix(&*state.clock);
        let mut c = state.db.acquire().await.map_err(|e| {
            tracing::error!(error = %e, "cannot get a database connection");
            ApiError::internal()
        })?;
        if setup::check_token(&mut c, token, now).await? {
            Ok(Self(token.to_owned()))
        } else {
            Err(ApiError::not_found())
        }
    }
}

/// A request that carries a valid `X-Enrol-Token`: an unused, unexpired
/// enrolment link. Anything else is the same 404 an unknown route gives.
#[derive(Debug, Clone)]
pub struct EnrolToken {
    pub link_id: String,
    pub user_id: String,
}

pub const ENROL_TOKEN_HEADER: &str = "x-enrol-token";

impl FromRequestParts<AppState> for EnrolToken {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = token_header(parts, ENROL_TOKEN_HEADER)?;
        let now = now_unix(&*state.clock);
        let mut c = state.db.acquire().await.map_err(|e| {
            tracing::error!(error = %e, "cannot get a database connection");
            ApiError::internal()
        })?;
        match enrol::check(&mut c, token, now).await? {
            Some((link_id, user_id)) => Ok(Self { link_id, user_id }),
            None => Err(ApiError::not_found()),
        }
    }
}

/// A request that carries the token of a live invite in `X-Invite-Token`. A
/// missing, wrong or used token is the 404 of an unknown route; an expired
/// invite is 410 `expired`.
#[derive(Debug, Clone)]
pub struct InviteToken {
    pub invite: Invite,
}

pub const INVITE_TOKEN_HEADER: &str = "x-invite-token";

impl FromRequestParts<AppState> for InviteToken {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = token_header(parts, INVITE_TOKEN_HEADER)?;
        let now = now_unix(&*state.clock);
        let mut c = state.db.acquire().await.map_err(|e| {
            tracing::error!(error = %e, "cannot get a database connection");
            ApiError::internal()
        })?;
        match invites::lookup(&mut c, token, now).await? {
            Lookup::Live(invite) => Ok(Self { invite }),
            Lookup::Expired(_) => Err(ApiError::expired(
                "This invite has expired. Ask for a new one.",
            )),
            Lookup::Unknown => Err(ApiError::not_found()),
        }
    }
}

/// An [`InviteToken`] whose invite has been claimed: the pending user it is
/// bound to is in `user_id`. An unclaimed invite is 409.
#[derive(Debug, Clone)]
pub struct ClaimedInvite {
    pub invite: Invite,
    pub user_id: String,
}

impl FromRequestParts<AppState> for ClaimedInvite {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let InviteToken { invite } = InviteToken::from_request_parts(parts, state).await?;
        match invite.user_id.clone() {
            Some(user_id) => Ok(Self { invite, user_id }),
            None => Err(ApiError::conflict("Choose a username first.")),
        }
    }
}

/// `axum::Json` for request bodies, with every rejection (bad JSON, wrong
/// content type, missing field, unknown enum value) answered as the API's
/// `400 {"error":"validation"}` instead of axum's plain text.
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(v)) => Ok(Self(v)),
            Err(rej) => {
                // Only the kind is logged: serde's message can echo the value.
                let kind = match &rej {
                    JsonRejection::MissingJsonContentType(_) => "missing_content_type",
                    JsonRejection::BytesRejection(_) => "unreadable_body",
                    JsonRejection::JsonSyntaxError(_) => "syntax_error",
                    JsonRejection::JsonDataError(_) => "data_error",
                    _ => "other",
                };
                tracing::debug!(kind, status = %rej.status(), "request body rejected");
                if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    return Err(ApiError::payload_too_large());
                }
                Err(ApiError::validation(match rej {
                    JsonRejection::MissingJsonContentType(_) => {
                        "The request must be JSON (Content-Type: application/json)."
                    }
                    JsonRejection::BytesRejection(_) => "The request body could not be read.",
                    _ => "The request body is not valid.",
                }))
            }
        }
    }
}
