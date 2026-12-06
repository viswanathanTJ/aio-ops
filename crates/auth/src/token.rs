//! Opaque random tokens, stored only as their SHA-256.

use aio_ops_core::Clock;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

/// A fresh token: 32 random bytes as base64url (43 characters, no padding) and
/// the SHA-256 that is stored in the database.
///
/// # Panics
/// If the operating system cannot supply randomness.
#[must_use]
pub fn new_token() -> (String, [u8; 32]) {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("system randomness is available");
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_token(&token);
    (token, hash)
}

#[must_use]
pub fn hash_token(t: &str) -> [u8; 32] {
    Sha256::digest(t.as_bytes()).into()
}

/// The clock's current time as Unix seconds (UTC).
#[must_use]
pub fn now_unix(clock: &dyn Clock) -> i64 {
    clock.now().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use aio_ops_core::SystemClock;

    use super::*;

    #[test]
    fn token_is_43_chars_and_hash_matches() {
        let (t, h) = new_token();
        assert_eq!(t.len(), 43);
        assert!(
            t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(hash_token(&t), h);
        assert_ne!(new_token().0, t);
    }

    #[test]
    fn now_unix_is_positive_seconds() {
        assert!(now_unix(&SystemClock) > 1_700_000_000);
    }
}
