// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! Error answers only the access lane gives, kept here so the shared
//! `error.rs` stays frozen.

use axum::http::StatusCode;

use crate::ApiError;

/// A password-step ticket that was sent but is unknown, used up or past its
/// five minutes (C2): the client starts the sign-in again.
pub(crate) fn ticket_expired() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "ticket_expired",
        "Your sign-in timed out. Start again.",
    )
}

/// A wrong authenticator code with `left` tries before the lockout (C3).
pub(crate) fn totp_mismatch(left: i64) -> ApiError {
    let message = if left == 1 {
        "That didn't match. 1 try left.".to_owned()
    } else {
        format!("That didn't match. {left} tries left.")
    };
    ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
}
