//! Recovery kit text: base32 of the 32 key bytes plus a 2-char checksum, shown in
//! hyphenated groups of 4. Decoding ignores case, spaces and hyphens.

use base32::Alphabet;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::Key32;

const ALPHABET: Alphabet = Alphabet::Rfc4648 { padding: false };
const SYMBOLS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const KEY_CHARS: usize = 52;
const KIT_CHARS: usize = 54;

/// The kit text is not a valid recovery kit.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KitError {
    /// Wrong length or characters outside the base32 alphabet.
    #[error("the recovery kit has the wrong format")]
    Format,
    /// The checksum does not match: a typo or a missing character.
    #[error("the recovery kit checksum does not match")]
    Checksum,
}

/// Two base32 characters from the first 10 bits of SHA-256 of the key.
fn checksum(key: &[u8; 32]) -> [u8; 2] {
    let h = Sha256::digest(key);
    let bits = (usize::from(h[0]) << 2) | (usize::from(h[1]) >> 6);
    [SYMBOLS[bits >> 5], SYMBOLS[bits & 31]]
}

/// Encodes a recovery key as 54 characters in hyphenated groups of 4.
#[must_use]
pub fn encode_kit(rk: &Key32) -> Zeroizing<String> {
    let body = Zeroizing::new(base32::encode(ALPHABET, rk.expose()));
    let mut flat = Zeroizing::new(String::with_capacity(KIT_CHARS));
    flat.push_str(&body);
    flat.extend(checksum(rk.expose()).map(char::from));
    let mut out = Zeroizing::new(String::with_capacity(KIT_CHARS + KIT_CHARS / 4));
    for (i, c) in flat.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// Decodes kit text back to the recovery key.
///
/// # Errors
/// [`KitError::Format`] for a wrong length or alphabet, [`KitError::Checksum`] when
/// the checksum fails. Typos are caught with probability about 1023/1024.
pub fn decode_kit(s: &str) -> Result<Key32, KitError> {
    let mut flat = Zeroizing::new(String::with_capacity(KIT_CHARS));
    for c in s.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        if !c.is_ascii() || flat.len() >= KIT_CHARS {
            return Err(KitError::Format);
        }
        flat.push(c.to_ascii_uppercase());
    }
    if flat.len() != KIT_CHARS || !flat.bytes().all(|b| SYMBOLS.contains(&b)) {
        return Err(KitError::Format);
    }
    let (body, sum) = flat.split_at(KEY_CHARS);
    let bytes = Zeroizing::new(base32::decode(ALPHABET, body).ok_or(KitError::Format)?);
    let key = Key32::from_slice(&bytes).map_err(|_| KitError::Format)?;
    // Non-canonical trailing bits would decode to the same key under another text.
    let canonical = Zeroizing::new(base32::encode(ALPHABET, key.expose()));
    if canonical.as_str() != body {
        return Err(KitError::Format);
    }
    if checksum(key.expose()).as_slice() != sum.as_bytes() {
        return Err(KitError::Checksum);
    }
    Ok(key)
}
