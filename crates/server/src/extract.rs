//! Request extractors: client metadata and the signed-in session.

use std::net::IpAddr;

use aio_ops_auth::invites::{self, Invite, Lookup};
use aio_ops_auth::sessions::{self, Session, StepUp};
use aio_ops_auth::{Role, User, allowlist, enrol, setup, token::now_unix, users};
use aio_ops_secrets::VaultState;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::header::USER_AGENT;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum_extra::extract::CookieJar;

use crate::cookies::SESSION_COOKIE;
use crate::middleware::{ClientIp, audit_blocked, snapshot};
use crate::routes::vault::errors;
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

/// The request header that marks a background poll: such a request reads the
/// session without keeping it alive (M1 §11.5).
pub const BACKGROUND_HEADER: &str = "x-aio-background";

/// Whether the request is a background poll: [`BACKGROUND_HEADER`] is exactly
/// `1`. Every session lookup for the request (CSRF layer and extractors)
/// honours it, so a background request never keeps the session alive.
pub(crate) fn is_background(h: &HeaderMap) -> bool {
    h.get(BACKGROUND_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1")
}

/// The live session for the request's cookie, if any. `touch` updates its
/// `last_seen_at` (see [`sessions::lookup`]).
pub(crate) async fn live_session(
    state: &AppState,
    jar: &CookieJar,
    touch: bool,
) -> Result<Option<(String, Session)>, ApiError> {
    let Some(token) = jar.get(SESSION_COOKIE).map(|c| c.value().to_owned()) else {
        return Ok(None);
    };
    let now = now_unix(&*state.clock);
    let mut c = state.db.acquire().await.map_err(|e| {
        tracing::error!(error = %e, "cannot get a database connection");
        ApiError::internal()
    })?;
    let session = sessions::lookup(&mut c, &token, now, touch).await?;
    Ok(session.map(|s| (token, s)))
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let touch = !is_background(&parts.headers);
        let Some((token, session)) = live_session(state, &jar, touch).await? else {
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
/// refusal reaches the `access_blocked` signal and is audited as
/// `access.blocked`, throttled per address. A request the middleware refused
/// never reaches an extractor, so no refusal is signalled twice.
pub(crate) async fn sensitive_ip_gate(state: &AppState, meta: &ReqMeta) -> Result<(), ApiError> {
    let snap = snapshot(state).await?;
    if allowlist::permits(&snap, meta.ip, true) {
        return Ok(());
    }
    crate::signals::access_blocked(state, meta.ip);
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
        crate::signals::stepup_allowed(parts)?;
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

/// A signed-in user cleared to change stored credentials (M1e channel
/// secrets, M2f DNS-provider tokens). Checks, in order:
///
/// | step | answer |
/// |---|---|
/// | the A6 step-up hook, IP gate, session, sudo ([`RequireSudo`]) | its answer (401, 403 `ip_blocked`, 403 `sudo_required`) |
/// | Vault `NotSetUp` | Ok: sudo alone, as before the Vault existed |
/// | Vault `Sealed` (including still starting) | 423 `vault_sealed` |
/// | no live secrets step-up (5 min) | 403 `secrets_required` |
///
/// The Vault's state is the store's effective state, and is observable only
/// after sudo.
#[derive(Debug, Clone)]
pub struct RequireSecretsIfVault(pub AuthSession);

impl FromRequestParts<AppState> for RequireSecretsIfVault {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        crate::signals::stepup_allowed(parts)?;
        // Sudo first, so the IP gate, session and sudo answers come in the
        // usual order and nobody without sudo learns the vault's state.
        let RequireSudo(auth) = RequireSudo::from_request_parts(parts, state).await?;
        match vault_state(state).await? {
            VaultState::NotSetUp => return Ok(Self(auth)),
            VaultState::Sealed => return Err(errors::vault_sealed()),
            VaultState::NeedsRecoveryKit | VaultState::Unlocked => {}
        }
        require_secrets_window(&auth, now_unix(&*state.clock))?;
        Ok(Self(auth))
    }
}

/// A signed-in user with a live secrets step-up (a passkey assertion within 5
/// minutes, `POST /api/auth/secrets/finish`). Checks, in order:
///
/// | step | answer |
/// |---|---|
/// | the A6 step-up hook | its answer |
/// | client address on the allowlist for sensitive actions | 403 `ip_blocked` |
/// | a live session | 401 `unauthorized` |
/// | Vault `NotSetUp` | 409 `vault_not_set_up` |
/// | Vault `Sealed` (including still starting) | 423 `vault_sealed` |
/// | no live secrets step-up | 403 `secrets_required` |
///
/// Sudo is not part of it; routes that also need sudo call
/// [`require_sudo_too`].
#[derive(Debug, Clone)]
pub struct RequireSecrets(pub AuthSession);

impl FromRequestParts<AppState> for RequireSecrets {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        crate::signals::stepup_allowed(parts)?;
        let meta = ReqMeta::from_request_parts(parts, state).await?;
        sensitive_ip_gate(state, &meta).await?;
        let auth = AuthSession::from_request_parts(parts, state).await?;
        match vault_state(state).await? {
            VaultState::NotSetUp => return Err(errors::vault_not_set_up()),
            VaultState::Sealed => return Err(errors::vault_sealed()),
            VaultState::NeedsRecoveryKit | VaultState::Unlocked => {}
        }
        require_secrets_window(&auth, now_unix(&*state.clock))?;
        Ok(Self(auth))
    }
}

/// For routes behind [`RequireSecrets`] that also need sudo (spec §7.4
/// "sudo + secrets"): 403 `sudo_required` without a live sudo window.
///
/// # Errors
/// As above.
pub fn require_sudo_too(auth: &AuthSession, now: i64) -> Result<(), ApiError> {
    if auth.session.has(StepUp::Sudo, now) {
        Ok(())
    } else {
        Err(ApiError::sudo_required())
    }
}

/// 403 `secrets_required` without a live secrets window. The reveal route
/// calls it for secrets only (a plain value needs no step-up).
pub(crate) fn require_secrets_window(auth: &AuthSession, now: i64) -> Result<(), ApiError> {
    if auth.session.has(StepUp::Secrets, now) {
        Ok(())
    } else {
        Err(errors::secrets_required())
    }
}

/// The Vault's effective state: a keyring found before startup finished reads
/// as `Sealed`, never `NotSetUp`. A database failure is 500.
async fn vault_state(state: &AppState) -> Result<VaultState, ApiError> {
    state
        .vault
        .store
        .effective_state()
        .await
        .map_err(|e| crate::util::internal(e, "cannot read the vault state"))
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
            Lookup::Expired(_) => Err(ApiError::expired(invites::EXPIRED)),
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;

    use aio_ops_audit::LocalKey;
    use aio_ops_auth::allowlist::{add, parse_entry};
    use aio_ops_auth::settings::{AllowlistScope, set_allowlist_scope};
    use aio_ops_core::{Config, SystemClock};
    use axum::body::Body;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::http::header::CONTENT_TYPE;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use crate::signals::test_hook;
    use crate::{AppState, api_router};

    /// Under the sensitive-only scope the middleware lets everyone through and
    /// the extractor refuses: each refusal reaches `access_blocked` exactly
    /// once, including ones the audit throttle swallows; a listed address
    /// does not.
    #[tokio::test]
    async fn sensitive_only_refusals_signal_access_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            public_url: "https://ops.example.com".parse().unwrap(),
            data_dir: dir.path().to_owned(),
            agent_socket: dir.path().join("agent.sock"),
            ..Config::default()
        };
        let db = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let state = AppState::new(config, db, key, Arc::new(SystemClock)).unwrap();
        {
            let mut c = state.db.acquire().await.unwrap();
            add(
                &mut c,
                parse_entry("203.0.113.0/24").unwrap(),
                None,
                "cli",
                1,
            )
            .await
            .unwrap();
            set_allowlist_scope(&mut c, AllowlistScope::SensitiveOnly)
                .await
                .unwrap();
        }
        let send = |peer: IpAddr| {
            let app =
                api_router(state.clone()).layer(MockConnectInfo(SocketAddr::new(peer, 40000)));
            async move {
                let req = Request::post("/api/auth/sudo/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap();
                app.oneshot(req).await.unwrap().status()
            }
        };

        let blocked: IpAddr = "198.51.100.91".parse().unwrap();
        let listed: IpAddr = "203.0.113.91".parse().unwrap();
        assert_eq!(send(blocked).await, StatusCode::FORBIDDEN);
        assert_eq!(send(blocked).await, StatusCode::FORBIDDEN);
        assert_eq!(send(listed).await, StatusCode::UNAUTHORIZED);
        assert_eq!(test_hook::blocked_count(blocked), 2, "one call per refusal");
        assert_eq!(test_hook::blocked_count(listed), 0);
    }

    /// The step-up extractors ask the access lane's network hook before
    /// anything else (contracts §l A6): a request rejected at each
    /// extractor's earliest existing step (no client address, no session)
    /// has still reached `signals::stepup_allowed`, exactly once for
    /// `RequireSudo` and `RequireSecrets` and twice for
    /// `RequireSecretsIfVault` (itself, then through `RequireSudo`).
    #[tokio::test]
    async fn stepup_extractors_call_the_access_hook_first() {
        use axum::extract::FromRequestParts;

        use super::{RequireSecrets, RequireSecretsIfVault, RequireSudo};

        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            public_url: "https://ops.example.com".parse().unwrap(),
            data_dir: dir.path().to_owned(),
            agent_socket: dir.path().join("agent.sock"),
            ..Config::default()
        };
        let db = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let state = AppState::new(config, db, key, Arc::new(SystemClock)).unwrap();
        let parts = |path: &str| Request::get(path).body(()).unwrap().into_parts().0;

        let mut p = parts("/stepup-first/sudo");
        assert!(
            RequireSudo::from_request_parts(&mut p, &state)
                .await
                .is_err()
        );
        let mut p = parts("/stepup-first/secrets");
        assert!(
            RequireSecrets::from_request_parts(&mut p, &state)
                .await
                .is_err()
        );
        let mut p = parts("/stepup-first/secrets-if-vault");
        assert!(
            RequireSecretsIfVault::from_request_parts(&mut p, &state)
                .await
                .is_err()
        );
        for (path, want) in [
            ("/stepup-first/sudo", 1),
            ("/stepup-first/secrets", 1),
            ("/stepup-first/secrets-if-vault", 2),
        ] {
            assert_eq!(test_hook::stepup_count(path), want, "{path}");
        }
        assert_eq!(test_hook::stepup_count("/stepup-first/never"), 0);
    }
}
