// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Project values (spec §5.1, §7.1): the one open path for a stored value and
//! the shared ⊕ override layering. A value is a padded plaintext sealed under
//! a fresh DEK with `aad::value(key_id, env_id, version)`; the DEK is wrapped
//! by the KEK with `aad::dek(value_row_id, mk_id)`.
//!
//! Plaintexts stay in `Zeroizing` buffers and are never logged.

use aio_ops_redact::Zeroizing;

use crate::aad;
use crate::crypto::{CryptoError, Envelope, Key32, envelope_open};
use crate::repo::values::{LayerRow, ValueRow};

/// Where a stored value lives, which its AAD binds it to, and its sealed
/// halves.
pub struct Sealed<'a> {
    /// The `vault_values` row id.
    pub id: &'a str,
    pub mk_id: &'a str,
    pub key_id: &'a str,
    /// `None` is the shared layer.
    pub env_id: Option<&'a str>,
    pub version: u32,
    pub ciphertext: &'a [u8],
    pub wrapped_dek: &'a [u8],
}

impl<'a> From<&'a ValueRow> for Sealed<'a> {
    fn from(r: &'a ValueRow) -> Self {
        Self {
            id: &r.id,
            mk_id: &r.mk_id,
            key_id: &r.key_id,
            env_id: r.env_id.as_deref(),
            version: r.version,
            ciphertext: &r.ciphertext,
            wrapped_dek: &r.wrapped_dek,
        }
    }
}

/// Opens a stored value with the project KEK. A ciphertext moved to another
/// row, key, environment or version fails.
///
/// # Errors
/// [`CryptoError`] for a wrong KEK or AAD, a swapped or altered half, or bad
/// padding.
pub fn open(kek: &Key32, s: &Sealed<'_>) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let dek_aad = aad::dek(s.id, s.mk_id)?;
    let value_aad = aad::value(s.key_id, s.env_id, s.version)?;
    let env = Envelope {
        ciphertext: s.ciphertext.to_vec(),
        wrapped_dek: s.wrapped_dek.to_vec(),
    };
    envelope_open(kek, &dek_aad, &value_aad, &env)
}

/// The text of a `plain` key's layer for the key list. `Ok(None)` when the
/// row carries no ciphertext (not a `plain` key, or not asked for) or is a
/// tombstone.
///
/// # Errors
/// [`CryptoError::Open`] when the value does not open or is not UTF-8.
pub fn decrypt_plain(
    kek: &Key32,
    row: &LayerRow,
) -> Result<Option<Zeroizing<String>>, CryptoError> {
    if row.tombstone {
        return Ok(None);
    }
    let (Some(ciphertext), Some(wrapped_dek)) = (&row.ciphertext, &row.wrapped_dek) else {
        return Ok(None);
    };
    let plain = open(
        kek,
        &Sealed {
            id: &row.id,
            mk_id: &row.mk_id,
            key_id: &row.key_id,
            env_id: row.env_id.as_deref(),
            version: row.version,
            ciphertext,
            wrapped_dek,
        },
    )?;
    // `from_utf8` on the borrowed buffer: no unzeroized copy on the error path.
    let text = std::str::from_utf8(&plain).map_err(|_| CryptoError::Open)?;
    Ok(Some(Zeroizing::new(text.to_owned())))
}

/// Spec §7.1 layering, `final(E) = shared ⊕ override(E)`: the override's
/// current row when there is one, else the shared row; a tombstone on top
/// hides the key (`None`).
#[must_use]
pub fn final_layer<'a>(
    shared: Option<&'a LayerRow>,
    over: Option<&'a LayerRow>,
) -> Option<&'a LayerRow> {
    over.or(shared).filter(|r| !r.tombstone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope_seal;

    fn layer(env_id: Option<&str>, version: u32, tombstone: bool) -> LayerRow {
        LayerRow {
            id: format!("v-{}-{version}", env_id.unwrap_or("s")),
            key_id: "k1".to_owned(),
            env_id: env_id.map(str::to_owned),
            env_slug: env_id.map(str::to_owned),
            version,
            mk_id: "mk1".to_owned(),
            is_empty: false,
            is_placeholder: false,
            tombstone,
            created_at: 1,
            created_by: "user:u1".to_owned(),
            created_by_name: None,
            ciphertext: None,
            wrapped_dek: None,
        }
    }

    fn sealed(kek: &Key32, mut row: LayerRow, text: &str) -> LayerRow {
        let env = envelope_seal(
            kek,
            &aad::dek(&row.id, &row.mk_id).unwrap(),
            &aad::value(&row.key_id, row.env_id.as_deref(), row.version).unwrap(),
            text.as_bytes(),
        );
        row.ciphertext = Some(env.ciphertext);
        row.wrapped_dek = Some(env.wrapped_dek);
        row
    }

    #[test]
    fn final_layer_rules() {
        let shared = layer(None, 2, false);
        let over = layer(Some("e1"), 1, false);
        let gone = layer(Some("e1"), 3, true);
        assert_eq!(final_layer(Some(&shared), None), Some(&shared));
        assert_eq!(final_layer(Some(&shared), Some(&over)), Some(&over));
        assert_eq!(final_layer(Some(&shared), Some(&gone)), None);
        assert_eq!(final_layer(None, Some(&over)), Some(&over));
        assert_eq!(final_layer(None, None), None);
        assert_eq!(final_layer(Some(&layer(None, 4, true)), None), None);
    }

    #[test]
    fn decrypt_plain_opens_and_refuses_moves() {
        let kek = Key32::random();
        let text = format!("https://ops.example.com/{}", 7 * 6);
        let row = sealed(&kek, layer(Some("e1"), 2, false), &text);
        assert_eq!(
            decrypt_plain(&kek, &row)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(text.as_str())
        );
        // No ciphertext, or a tombstone: nothing to show.
        assert_eq!(decrypt_plain(&kek, &layer(None, 1, false)).unwrap(), None);
        let mut tomb = row.clone();
        tomb.tombstone = true;
        assert_eq!(decrypt_plain(&kek, &tomb).unwrap(), None);
        // Moved to another version, environment or row: fails closed.
        for moved in [
            LayerRow {
                version: 3,
                ..row.clone()
            },
            LayerRow {
                env_id: None,
                ..row.clone()
            },
            LayerRow {
                id: "other".to_owned(),
                ..row.clone()
            },
        ] {
            assert_eq!(decrypt_plain(&kek, &moved), Err(CryptoError::Open));
        }
        // Another KEK fails too.
        assert_eq!(
            decrypt_plain(&Key32::random(), &row),
            Err(CryptoError::Open)
        );
    }
}
