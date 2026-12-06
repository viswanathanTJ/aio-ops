//! AES-256-GCM sealing of secrets at rest.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use aio_ops_audit::LocalKey;
use zeroize::Zeroizing;

use crate::AuthError;

const NONCE_LEN: usize = 12;

fn cipher(key: &LocalKey) -> Aes256Gcm {
    let subkey = key.derive("totp-seal/v1");
    Aes256Gcm::new_from_slice(&subkey[..]).expect("a derived key is 32 bytes")
}

/// Encrypts `plain` under a subkey of `key`, binding it to `aad`.
///
/// The result is a random 12-byte nonce followed by the ciphertext and tag.
///
/// # Panics
/// If the system cannot supply randomness.
#[must_use]
pub fn seal(key: &LocalKey, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce = Nonce::generate();
    let ciphertext = cipher(key)
        .encrypt(&nonce, Payload { msg: plain, aad })
        .expect("AES-GCM encryption of a short secret cannot fail");
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypts what [`seal`] produced. A wrong key, wrong `aad` or any change to
/// `sealed` is a `Crypto` error.
pub fn open(key: &LocalKey, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let fail = || AuthError::Crypto("could not open sealed value".to_owned());
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN).ok_or_else(fail)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| fail())?;
    cipher(key)
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| fail())
}
