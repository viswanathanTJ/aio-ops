//! CSRF tokens derived from the session id, so nothing is stored.

use aio_ops_audit::LocalKey;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;

/// `base64url(HMAC(key, "csrf/v1" ‖ session_id))`.
#[must_use]
pub fn token(key: &LocalKey, session_id: &str) -> String {
    URL_SAFE_NO_PAD.encode(key.hmac(&[b"csrf/v1", session_id.as_bytes()]))
}

/// Whether `presented` is the token for `session_id`, in constant time.
#[must_use]
pub fn matches(key: &LocalKey, session_id: &str, presented: &str) -> bool {
    token(key, session_id)
        .as_bytes()
        .ct_eq(presented.as_bytes())
        .into()
}
