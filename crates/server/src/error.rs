use aio_ops_auth::{AuthError, lockout};
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

use crate::agent_client::AgentCallError;

/// JSON error body: `{"error": code, "message": message}`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Stable machine-readable code, e.g. `not_found`.
    pub error: String,
    /// Human-readable explanation.
    pub message: String,
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    /// Seconds for the `Retry-After` header.
    retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "no such API route")
    }

    pub fn agent_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "the privileged agent is not available",
        )
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Sign in to continue.",
        )
    }

    /// Wrong credentials: the same `unauthorized` code with the retry copy.
    pub fn mismatch() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "That didn't match. Try again.",
        )
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", msg)
    }

    pub fn sudo_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "sudo_required",
            "Confirm it's you to continue.",
        )
    }

    pub fn ip_blocked() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "ip_blocked",
            "Access from this network isn't allowed.",
        )
    }

    pub fn locked(retry_after_s: u64) -> Self {
        Self {
            retry_after: Some(retry_after_s),
            ..Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "locked",
                "Too many attempts. Try again in 15 minutes.",
            )
        }
    }

    pub fn rate_limited(retry_after_s: u64) -> Self {
        Self {
            retry_after: Some(retry_after_s),
            ..Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many requests. Slow down and try again.",
            )
        }
    }

    /// A link that was good once and has run out (410).
    pub fn expired(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::GONE, "expired", msg)
    }

    pub fn validation(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "validation", msg)
    }

    /// A request body over the size limit (413). Same `validation` code: the
    /// request is what is wrong with it.
    pub fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "validation",
            "The request body is too large.",
        )
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", msg)
    }

    /// A change that would lock the caller's own address out. Same status as `conflict`; the code
    /// lets the UI ask for a typed confirmation instead of showing a plain error.
    pub fn self_block(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "self_block", msg)
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Something went wrong on the server.",
        )
    }

    /// Like `From<AuthError>`, but a lock sends the time that is really left
    /// (`until - now`, at least 1 second) in `Retry-After`.
    pub fn from_auth(e: AuthError, now: i64) -> Self {
        match e {
            AuthError::Locked { until } => Self::locked((until - now).max(1).unsigned_abs()),
            other => Self::from(other),
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Mismatch => Self::mismatch(),
            AuthError::Locked { .. } => Self::locked(lockout::LOCK_S.unsigned_abs()),
            AuthError::Validation(msg) => Self::validation(msg),
            AuthError::Conflict(msg) => Self::conflict(msg),
            AuthError::NotFound => Self::not_found(),
            AuthError::Db(_) | AuthError::Crypto(_) | AuthError::Webauthn(_) => {
                // The variant only; the payloads can carry sensitive detail.
                tracing::error!(kind = auth_kind(&e), "auth operation failed");
                Self::internal()
            }
        }
    }
}

fn auth_kind(e: &AuthError) -> &'static str {
    match e {
        AuthError::Db(_) => "db",
        AuthError::Crypto(_) => "crypto",
        AuthError::Webauthn(_) => "webauthn",
        AuthError::Validation(_) => "validation",
        AuthError::Conflict(_) => "conflict",
        AuthError::NotFound => "not_found",
        AuthError::Mismatch => "mismatch",
        AuthError::Locked { .. } => "locked",
    }
}

impl From<AgentCallError> for ApiError {
    fn from(e: AgentCallError) -> Self {
        // Details stay in the log; callers only learn that the agent is out.
        tracing::warn!(error = %e, "agent call failed");
        Self::agent_unavailable()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            error: self.code.to_owned(),
            message: self.message,
        };
        let mut res = (self.status, Json(body)).into_response();
        if let Some(s) = self.retry_after {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        res
    }
}
