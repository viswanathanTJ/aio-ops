//! Envelope crypto for the Vault: 32-byte keys, HKDF subkeys, AES-256-GCM with
//! bound AAD, 32-byte padding buckets and keyed fingerprints.
//!
//! No function here logs, formats or returns key or plaintext bytes in an error.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// HKDF info for the project-value KEK derived from the master key.
pub const INFO_KEK: &str = "aio-ops/vault/kek/v1";
/// HKDF info for the fingerprint key derived from the master key.
pub const INFO_FP: &str = "aio-ops/vault/fp/v1";
/// HKDF info for the system KEK derived from the system key.
pub const INFO_SKEK: &str = "aio-ops/vault/system-kek/v1";

const NONCE_LEN: usize = 12;
const BUCKET: usize = 32;

/// A crypto operation failed. The message never carries key or plaintext bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// A key was not exactly 32 bytes.
    #[error("a key must be exactly 32 bytes")]
    KeyLength,
    /// A sealed value could not be opened: wrong key or AAD, truncated, or altered.
    #[error("could not open sealed value")]
    Open,
    /// An AAD or fingerprint component was empty, contained a delimiter, or was reserved.
    #[error("invalid associated-data component")]
    BadAad,
    /// A padded plaintext is malformed.
    #[error("malformed padded value")]
    Padding,
}

/// A 32-byte secret key. Zeroized on drop; no `Clone`, no `Serialize`.
pub struct Key32(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

impl Key32 {
    /// A fresh random key.
    ///
    /// # Panics
    /// If the system cannot supply randomness.
    #[must_use]
    pub fn random() -> Self {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom::fill(b.as_mut_slice()).expect("system randomness is available");
        Self(b)
    }

    /// Wraps exactly 32 bytes.
    ///
    /// # Errors
    /// [`CryptoError::KeyLength`] for any other length.
    pub fn from_slice(b: &[u8]) -> Result<Self, CryptoError> {
        if b.len() != 32 {
            return Err(CryptoError::KeyLength);
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(b);
        Ok(Self(k))
    }

    /// The raw key bytes. Handle with care.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

/// HKDF-SHA256 (empty salt) subkey of `parent` for `info`.
///
/// # Panics
/// Never in practice: 32 bytes is a valid HKDF-SHA256 output length.
#[must_use]
pub fn derive(parent: &Key32, info: &'static str) -> Key32 {
    let hk = Hkdf::<Sha256>::new(None, parent.expose());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), okm.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    Key32(okm)
}

fn cipher(key: &Key32) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key.expose()).expect("a Key32 is 32 bytes")
}

/// AES-256-GCM encrypts `plain` under `key`, binding it to `aad`.
/// Output: random 12-byte nonce, then ciphertext and tag.
///
/// # Panics
/// If the system cannot supply randomness.
#[must_use]
pub fn seal(key: &Key32, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce = Nonce::generate();
    let ct = cipher(key)
        .encrypt(&nonce, Payload { msg: plain, aad })
        .expect("AES-GCM encryption of an in-memory value cannot fail");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Decrypts what [`seal`] produced, with the same `key` and `aad`.
///
/// # Errors
/// [`CryptoError::Open`] for a wrong key or AAD, a short blob or tampering.
pub fn open(key: &Key32, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce, ct) = blob.split_at_checked(NONCE_LEN).ok_or(CryptoError::Open)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Open)?;
    cipher(key)
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Open)
}

fn padded_len(len: usize) -> usize {
    (4 + len).div_ceil(BUCKET) * BUCKET
}

/// Pads `v` to a 32-byte bucket: u32 big-endian length, the value, zero fill.
///
/// # Panics
/// If `v` is longer than `u32::MAX` bytes.
#[must_use]
pub fn pad(v: &[u8]) -> Zeroizing<Vec<u8>> {
    let len = u32::try_from(v.len()).expect("a value is shorter than 4 GiB");
    let mut out = Zeroizing::new(Vec::with_capacity(padded_len(v.len())));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(v);
    out.resize(padded_len(v.len()), 0);
    out
}

/// Reverses [`pad`]. Never panics on hostile input.
///
/// # Errors
/// [`CryptoError::Padding`] for a bad length prefix, wrong bucket size or non-zero fill.
pub fn unpad(p: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (prefix, rest) = p.split_first_chunk::<4>().ok_or(CryptoError::Padding)?;
    let len = usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| CryptoError::Padding)?;
    if len > rest.len() || padded_len(len) != p.len() {
        return Err(CryptoError::Padding);
    }
    let (value, fill) = rest.split_at(len);
    if fill.iter().any(|b| *b != 0) {
        return Err(CryptoError::Padding);
    }
    Ok(Zeroizing::new(value.to_vec()))
}

/// A value sealed under a fresh DEK, with the DEK wrapped by a KEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Nonce, ciphertext and tag of the padded value under the DEK.
    pub ciphertext: Vec<u8>,
    /// Nonce, ciphertext and tag of the DEK under the KEK.
    pub wrapped_dek: Vec<u8>,
}

/// Seals `plain` (padded) under a fresh DEK with `value_aad`; wraps the DEK under
/// `kek` with `dek_aad`.
#[must_use]
pub fn envelope_seal(kek: &Key32, dek_aad: &[u8], value_aad: &[u8], plain: &[u8]) -> Envelope {
    let dek = Key32::random();
    let ciphertext = seal(&dek, value_aad, &pad(plain));
    let wrapped_dek = seal(kek, dek_aad, dek.expose());
    Envelope {
        ciphertext,
        wrapped_dek,
    }
}

/// Opens an [`Envelope`] and returns the unpadded value.
///
/// # Errors
/// [`CryptoError`] for a wrong KEK or AAD, a swapped or altered half, or bad padding.
pub fn envelope_open(
    kek: &Key32,
    dek_aad: &[u8],
    value_aad: &[u8],
    env: &Envelope,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let dek_bytes = open(kek, dek_aad, &env.wrapped_dek)?;
    let dek = Key32::from_slice(&dek_bytes)?;
    let padded = open(&dek, value_aad, &env.ciphertext)?;
    unpad(&padded)
}

/// `HMAC-SHA256(fpk, key_id || 0x00 || value)`, the keyed fingerprint of a value.
///
/// # Panics
/// Never in practice: HMAC accepts a 32-byte key.
///
/// # Errors
/// [`CryptoError::BadAad`] when `key_id` contains a NUL byte (the separator).
pub fn fingerprint(fpk: &Key32, key_id: &str, value: &[u8]) -> Result<[u8; 32], CryptoError> {
    if key_id.contains('\0') {
        return Err(CryptoError::BadAad);
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(fpk.expose())
        .expect("HMAC accepts any key length");
    mac.update(key_id.as_bytes());
    mac.update(&[0]);
    mac.update(value);
    Ok(mac.finalize().into_bytes().into())
}
