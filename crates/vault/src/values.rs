// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Project values (spec §5.1, §7.1): the one seal and open path for a stored
//! value, and the shared ⊕ override layering. A value is a padded plaintext
//! sealed under a fresh DEK with `aad::value(key_id, env_id, version)`; the
//! DEK is wrapped by the KEK with `aad::dek(value_row_id, mk_id)`.
//!
//! Rows are append-only: a set, a restore and an override tombstone each add
//! the layer's next version. Plaintexts stay in `Zeroizing` buffers or
//! [`SecretValue`]s and are never logged.

use aio_ops_db::sqlx::{self, SqliteConnection};
use aio_ops_redact::Zeroizing;
use aio_ops_secrets::SecretValue;

use crate::aad;
use crate::crypto::{CryptoError, Envelope, Key32, envelope_open, envelope_seal, fingerprint};
use crate::flags;
use crate::keyring::Keys;
use crate::model::{self, Source};
use crate::repo::values::{self as repo, FeedRow, LayerRow, NewValue, ValueMeta, ValueRow};

/// Writing or reading a value failed. Never carries a plaintext.
#[derive(Debug, thiserror::Error)]
pub enum ValueError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Who wrote a version, how and when.
#[derive(Clone, Copy, Debug)]
pub struct Origin<'a> {
    pub source: Source,
    /// Set only with [`Source::Restore`]: the version the value came from.
    pub restored_from_version: Option<u32>,
    /// The actor, e.g. `user:{id}`.
    pub by: &'a str,
    pub now: i64,
}

/// Appends the layer's next version holding `plain`, or a tombstone when
/// `plain` is `None` (sealed over an empty value, since every row carries a
/// ciphertext).
///
/// A tombstone's `fp` is therefore the keyed fingerprint of the empty
/// string, the same as a real empty value's. Any fingerprint comparison (the
/// M3b compare, for one) must check `tombstone` too, or a removed value
/// matches an empty one.
async fn append(
    db: &mut SqliteConnection,
    keys: &Keys,
    key_id: &str,
    env_id: Option<&str>,
    plain: Option<&[u8]>,
    origin: &Origin<'_>,
) -> Result<ValueMeta, ValueError> {
    let id = model::new_id();
    let version = repo::next_version(db, key_id, env_id).await?;
    let bytes = plain.unwrap_or_default();
    let sealed = envelope_seal(
        &keys.kek(),
        &aad::dek(&id, keys.mk_id())?,
        &aad::value(key_id, env_id, version)?,
        bytes,
    );
    let fp = fingerprint(&keys.fpk(), key_id, bytes)?;
    let (is_empty, is_placeholder) = match plain {
        Some(v) => (
            flags::is_empty(v),
            // A value is UTF-8 text; anything else is never a placeholder.
            std::str::from_utf8(v).is_ok_and(flags::is_placeholder),
        ),
        None => (false, false),
    };
    let row = repo::insert(
        db,
        &NewValue {
            id,
            key_id: key_id.to_owned(),
            env_id: env_id.map(str::to_owned),
            version,
            ciphertext: sealed.ciphertext,
            wrapped_dek: sealed.wrapped_dek,
            mk_id: keys.mk_id().to_owned(),
            fp: fp.to_vec(),
            is_empty,
            is_placeholder,
            tombstone: plain.is_none(),
            source: origin.source.as_str().to_owned(),
            restored_from_version: origin.restored_from_version,
            created_at: origin.now,
            created_by: origin.by.to_owned(),
        },
    )
    .await?;
    Ok(ValueMeta {
        id: row.id,
        version: row.version,
        is_empty: row.is_empty,
        is_placeholder: row.is_placeholder,
        tombstone: row.tombstone,
        source: row.source,
        restored_from_version: row.restored_from_version,
        created_at: row.created_at,
        created_by: row.created_by,
    })
}

/// Seals `plain` as the next version of the key's layer (`env_id = None` is
/// the shared layer) with its keyed fingerprint and `is_empty` /
/// `is_placeholder` flags. The caller holds `BEGIN IMMEDIATE`.
///
/// # Errors
/// [`ValueError::Db`] when the database fails; [`ValueError::Crypto`] when an
/// id cannot be bound into the AAD.
pub async fn set_value(
    db: &mut SqliteConnection,
    keys: &Keys,
    key_id: &str,
    env_id: Option<&str>,
    plain: &SecretValue,
    origin: &Origin<'_>,
) -> Result<ValueMeta, ValueError> {
    append(db, keys, key_id, env_id, Some(plain.expose()), origin).await
}

/// Appends an override tombstone (spec §7.1: it hides the shared value for
/// that environment). `Ok(None)` when the layer's current version already is
/// one: nothing is written.
///
/// # Errors
/// As [`set_value`].
pub async fn tombstone(
    db: &mut SqliteConnection,
    keys: &Keys,
    key_id: &str,
    env_id: Option<&str>,
    origin: &Origin<'_>,
) -> Result<Option<ValueMeta>, ValueError> {
    if repo::current(db, key_id, env_id)
        .await?
        .is_some_and(|r| r.tombstone)
    {
        return Ok(None);
    }
    append(db, keys, key_id, env_id, None, origin)
        .await
        .map(Some)
}

/// Opens one stored version with the loaded keys. A row whose ciphertext or
/// DEK was moved from another row, key, environment or version fails.
///
/// # Errors
/// [`CryptoError`] when the value does not open.
pub fn decrypt(keys: &Keys, row: &ValueRow) -> Result<SecretValue, CryptoError> {
    let mut plain = open(&keys.kek(), &row.into())?;
    Ok(SecretValue::new(std::mem::take(&mut *plain)))
}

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

impl<'a> From<&'a FeedRow> for Sealed<'a> {
    fn from(r: &'a FeedRow) -> Self {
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
