//! The session cookie.

use aio_ops_auth::sessions::ABSOLUTE_S;
use axum_extra::extract::cookie::{Cookie, SameSite};
use time::Duration;

pub const SESSION_COOKIE: &str = "aio_session";

fn base(value: String, max_age: Duration) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, value))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .secure(true)
        .max_age(max_age)
        .build()
}

/// The cookie that carries a session token for the session's whole lifetime.
pub fn session_cookie(token: &str) -> Cookie<'static> {
    base(token.to_owned(), Duration::seconds(ABSOLUTE_S))
}

/// An expired cookie that makes the browser forget the session.
pub fn removal() -> Cookie<'static> {
    base(String::new(), Duration::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cookie_attributes() {
        let c = session_cookie("tok").to_string();
        for part in [
            "aio_session=tok",
            "HttpOnly",
            "SameSite=Strict",
            "Secure",
            "Path=/",
            "Max-Age=604800",
        ] {
            assert!(c.contains(part), "{part} missing from {c}");
        }
    }

    #[test]
    fn removal_expires_immediately() {
        let c = removal().to_string();
        assert!(c.contains("Max-Age=0"), "{c}");
        assert!(c.starts_with("aio_session=;"), "{c}");
    }
}
