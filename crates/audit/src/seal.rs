//! AES-256-GCM sealing of values at rest, under a labelled subkey of the local key.
//!
//! Labels in use (a new label is a contract amendment): `totp-seal/v1`,
//! `secret-store-stub/v1`.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::LocalKey;

const NONCE_LEN: usize = 12;

/// A sealed value could not be opened: wrong key, label or AAD, or it was altered.
#[derive(Debug, thiserror::Error)]
#[error("could not open sealed value")]
pub struct SealError;

fn cipher(key: &LocalKey, label: &str) -> Aes256Gcm {
    let subkey = key.derive(label);
    Aes256Gcm::new_from_slice(&subkey[..]).expect("a derived key is 32 bytes")
}

/// Encrypts `plain` under the subkey of `key` for `label`, binding it to `aad`.
///
/// The result is a random 12-byte nonce followed by the ciphertext and tag.
///
/// # Panics
/// If the system cannot supply randomness.
#[must_use]
pub fn seal_with(key: &LocalKey, label: &str, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce = Nonce::generate();
    let ciphertext = cipher(key, label)
        .encrypt(&nonce, Payload { msg: plain, aad })
        .expect("AES-GCM encryption of a short secret cannot fail");
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypts what [`seal_with`] produced with the same `label` and `aad`.
pub fn open_with(
    key: &LocalKey,
    label: &str,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN).ok_or(SealError)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| SealError)?;
    cipher(key, label)
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| SealError)
}
