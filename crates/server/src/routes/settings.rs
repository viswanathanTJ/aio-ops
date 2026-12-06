//! Sign-in method and allowlist-scope settings, changed by an owner after a
//! sudo step-up.
//!
//! The guard (P22, F6) looks at every owner, not just the caller: the new
//! methods must leave each of them a way to sign in. Recovery codes are not
//! counted; they recover an account, they do not sign in.

use aio_ops_audit::AuditResult;
use aio_ops_auth::guards;
use aio_ops_auth::settings::{self, AllowlistScope as Scope, AuthMethods as Methods};
use aio_ops_auth::{Role, users};
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::extract::{ApiJson, ReqMeta, RequireOwner, RequireOwnerSudo};
use crate::util::{actor_still_owner, audit_in, commit, immediate, internal};
use crate::{ApiError, AppState, ErrorBody};

/// Which sign-in methods are turned on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
pub struct AuthMethods {
    pub passkey: bool,
    pub password_totp: bool,
}

/// What the IP allowlist guards.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistScope {
    /// The whole panel.
    Panel,
    /// Only sensitive actions (sudo and what needs it).
    SensitiveOnly,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuthSettings {
    pub methods: AuthMethods,
    pub allowlist_scope: AllowlistScope,
}

impl From<AuthMethods> for Methods {
    fn from(m: AuthMethods) -> Self {
        Self {
            passkey: m.passkey,
            password_totp: m.password_totp,
        }
    }
}

impl From<Methods> for AuthMethods {
    fn from(m: Methods) -> Self {
        Self {
            passkey: m.passkey,
            password_totp: m.password_totp,
        }
    }
}

impl From<AllowlistScope> for Scope {
    fn from(s: AllowlistScope) -> Self {
        match s {
            AllowlistScope::Panel => Self::Panel,
            AllowlistScope::SensitiveOnly => Self::SensitiveOnly,
        }
    }
}

impl From<Scope> for AllowlistScope {
    fn from(s: Scope) -> Self {
        match s {
            Scope::Panel => Self::Panel,
            Scope::SensitiveOnly => Self::SensitiveOnly,
        }
    }
}

/// The current sign-in settings.
#[utoipa::path(
    get,
    path = "/api/settings/auth",
    responses(
        (status = 200, description = "The settings", body = AuthSettings),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner", body = ErrorBody),
    )
)]
pub(crate) async fn get_auth(
    State(state): State<AppState>,
    _owner: RequireOwner,
) -> Result<Json<AuthSettings>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    Ok(Json(AuthSettings {
        methods: settings::auth_methods(&mut c).await?.into(),
        allowlist_scope: settings::allowlist_scope(&mut c).await?.into(),
    }))
}

/// Replaces the sign-in settings. At least one method must stay on, and every
/// owner must keep a way to sign in with the methods that remain.
#[utoipa::path(
    put,
    path = "/api/settings/auth",
    request_body = AuthSettings,
    responses(
        (status = 200, description = "The settings after the change", body = AuthSettings),
        (status = 400, description = "Both methods are off", body = ErrorBody),
        (status = 403, description = "Not an owner, or sudo needed", body = ErrorBody),
        (status = 409, description = "An owner would be left with no way to sign in", body = ErrorBody),
    )
)]
pub(crate) async fn put_auth(
    State(state): State<AppState>,
    owner: RequireOwnerSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<AuthSettings>,
) -> Result<Json<AuthSettings>, ApiError> {
    if !body.methods.passkey && !body.methods.password_totp {
        return Err(ApiError::validation("Turn on at least one sign-in method."));
    }
    let methods = Methods::from(body.methods);
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &owner.0.user).await?;
    for user in users::list(&mut tx).await? {
        if user.role == Role::Owner
            && !guards::usable(methods, guards::factors(&mut tx, &user.id).await?)
        {
            return Err(ApiError::conflict(format!(
                "This would leave the owner {} with no way to sign in.",
                user.username
            )));
        }
    }
    settings::set_auth_methods(&mut tx, methods).await?;
    settings::set_allowlist_scope(&mut tx, body.allowlist_scope.into()).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "settings.auth_changed",
            Some(&owner.0.user),
            &meta,
            None,
            serde_json::json!({
                "passkey": body.methods.passkey,
                "password_totp": body.methods.password_totp,
                "allowlist_scope": body.allowlist_scope,
            }),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    Ok(Json(body))
}
