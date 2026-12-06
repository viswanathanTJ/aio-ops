// Scaffold-owned and frozen (contracts §c.1). Other lanes: do not edit.
//! Secret-carrying wire types shared by every lane. Debug and Display are
//! redacted, the buffer is zeroized on drop, and `SecretBytes` travels as
//! standard base64. They are `Clone` and `PartialEq` because they cross the
//! wire inside `Op` values; equality is not constant-time, so never compare
//! them to authenticate anything. Serde's intermediate buffers (for example
//! the base64 `String` while decoding on the wire) are outside the zeroize
//! guarantee.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

const REDACTED: &str = "[redacted]";

/// Secret binary value (keys, ciphertext). Wire form: base64 string.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

/// Secret text value (tokens, passwords). Wire form: plain string.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for SecretBytes {}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for SecretString {}

impl SecretBytes {
    /// The secret bytes. Callers must not log or persist them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl SecretString {
    /// The secret text. Callers must not log or persist it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}
impl From<&[u8]> for SecretBytes {
    fn from(v: &[u8]) -> Self {
        Self(v.to_vec())
    }
}
impl From<String> for SecretString {
    fn from(v: String) -> Self {
        Self(v)
    }
}
impl From<&str> for SecretString {
    fn from(v: &str) -> Self {
        Self(v.to_owned())
    }
}

macro_rules! redacted_fmt {
    ($t:ty, $name:literal) => {
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($name, "({})"), REDACTED)
            }
        }
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(REDACTED)
            }
        }
    };
}
redacted_fmt!(SecretBytes, "SecretBytes");
redacted_fmt!(SecretString, "SecretString");

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self)
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(&self.0))
    }
}
impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut text = String::deserialize(d)?;
        let out = STANDARD.decode(&text).map_err(serde::de::Error::custom);
        text.zeroize();
        out.map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_are_redacted() {
        let s = SecretString::from("abc");
        assert!(!format!("{s:?}").contains("abc"));
        assert!(!format!("{s}").contains("abc"));
        let b = SecretBytes::from(b"abc".to_vec());
        assert!(!format!("{b:?}").contains("abc"));
        assert!(!format!("{b}").contains("abc"));
        assert!(!format!("{b:?}").contains("YWJj"));
    }

    #[test]
    fn string_is_plain_on_the_wire() {
        let s = SecretString::from("p@ss");
        assert_eq!(serde_json::to_string(&s).unwrap(), r#""p@ss""#);
        let back: SecretString = serde_json::from_str(r#""p@ss""#).unwrap();
        assert_eq!(back.expose(), "p@ss");
    }

    #[test]
    fn bytes_are_base64_on_the_wire() {
        let b = SecretBytes::from(vec![0u8, 1, 2, 250, 255]);
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(json, r#""AAEC+v8=""#);
        let back: SecretBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(back.expose(), &[0, 1, 2, 250, 255]);
    }

    #[test]
    fn bad_base64_is_rejected() {
        assert!(serde_json::from_str::<SecretBytes>(r#""not base64!""#).is_err());
    }

    #[test]
    fn zeroize_clears_the_buffer() {
        let mut s = SecretString::from("abc");
        s.zeroize();
        assert_eq!(s.expose(), "");
        let mut b = SecretBytes::from(vec![1, 2, 3]);
        b.zeroize();
        assert!(b.expose().is_empty());
    }
}
