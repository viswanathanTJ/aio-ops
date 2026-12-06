//! AES-256-GCM sealing of TOTP secrets at rest: thin wrappers over
//! [`aio_ops_audit::seal_with`] / [`aio_ops_audit::open_with`] with the
//! `totp-seal/v1` label, so blobs sealed by earlier releases still open.

use aio_ops_audit::{LocalKey, open_with, seal_with};
use zeroize::Zeroizing;

use crate::AuthError;

const LABEL: &str = "totp-seal/v1";

/// Encrypts `plain` under a subkey of `key`, binding it to `aad`.
///
/// The result is a random 12-byte nonce followed by the ciphertext and tag.
///
/// # Panics
/// If the system cannot supply randomness.
#[must_use]
pub fn seal(key: &LocalKey, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    seal_with(key, LABEL, aad, plain)
}

/// Decrypts what [`seal`] produced. A wrong key, wrong `aad` or any change to
/// `sealed` is a `Crypto` error.
pub fn open(key: &LocalKey, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    open_with(key, LABEL, aad, sealed)
        .map_err(|_| AuthError::Crypto("could not open sealed value".to_owned()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    // Same fixed vectors as crates/audit/tests/seal_golden.rs, produced once by
    // this module's `seal` at v0.0.1. Test-only key.
    const KEY_HEX: &str = "a5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e";
    const AAD: &[u8] = b"01HZZZZZZZZZZZZZZZZZZZZZZZ";
    const PLAIN: &[u8] = b"JBSWY3DPEHPK3PXP";
    const BLOB_HEX: &str =
        "9a734ff380f1a4f838c1aa5c29494224d6a8020cb664cc5ebf130847f905b31b624b76af00e81989911f5dc0";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn v001_totp_blob_opens_through_wrapper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        std::fs::write(&path, unhex(KEY_HEX)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let key = LocalKey::load_or_create(&path).unwrap();
        let blob = unhex(BLOB_HEX);
        assert_eq!(&open(&key, AAD, &blob).unwrap()[..], PLAIN);
        let err = open(&key, b"other", &blob).unwrap_err();
        assert!(matches!(err, AuthError::Crypto(m) if m == "could not open sealed value"));
        assert_eq!(
            &open(&key, AAD, &seal(&key, AAD, PLAIN)).unwrap()[..],
            PLAIN
        );
    }
}
