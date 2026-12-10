//! Associated-data builders. Each ciphertext is bound to where it lives, so moving
//! it to another row, key, environment, version or slot makes decryption fail.
//! The byte strings are fixed by the design spec (section 5.1); never change them.
//!
//! Components are joined with `|`, so the encoding is only injective when no
//! component is empty or contains `|`, and `"shared"` is reserved for "no
//! environment". Every builder refuses those inputs with [`CryptoError::BadAad`].

use crate::crypto::CryptoError;

fn check(parts: &[&str]) -> Result<(), CryptoError> {
    if parts.iter().any(|p| p.is_empty() || p.contains('|')) {
        return Err(CryptoError::BadAad);
    }
    Ok(())
}

/// Project value: `aio-ops/v1/value|{key_id}|{env_id or "shared"}|{version}`.
///
/// # Errors
/// [`CryptoError::BadAad`] for an empty or `|`-containing component, or an
/// `env_id` of `"shared"` (reserved for `None`).
///
/// This `"shared"` sentinel is the AAD's own and is frozen with the format.
/// It happens to equal the routes' `SHARED` layer name
/// (`aio_ops_server::routes::vault::projects::SHARED`, the `…/values/shared`
/// path segment), which is separate: the routes map `shared` to `None`
/// before calling here, and an environment can never be named `shared`.
pub fn value(key_id: &str, env_id: Option<&str>, version: u32) -> Result<Vec<u8>, CryptoError> {
    if env_id == Some("shared") {
        return Err(CryptoError::BadAad);
    }
    let env = env_id.unwrap_or("shared");
    check(&[key_id, env])?;
    Ok(format!("aio-ops/v1/value|{key_id}|{env}|{version}").into_bytes())
}

/// Project DEK wrapper: `aio-ops/v1/dek|{value_row_id}|{mk_id}`.
///
/// # Errors
/// [`CryptoError::BadAad`] for an empty or `|`-containing component.
pub fn dek(value_row_id: &str, mk_id: &str) -> Result<Vec<u8>, CryptoError> {
    check(&[value_row_id, mk_id])?;
    Ok(format!("aio-ops/v1/dek|{value_row_id}|{mk_id}").into_bytes())
}

/// System value: `aio-ops/v1/sys|{owner_kind}|{owner_id}|{field}|{version}`.
///
/// # Errors
/// [`CryptoError::BadAad`] for an empty or `|`-containing component.
pub fn sys(
    owner_kind: &str,
    owner_id: &str,
    field: &str,
    version: u32,
) -> Result<Vec<u8>, CryptoError> {
    check(&[owner_kind, owner_id, field])?;
    Ok(format!("aio-ops/v1/sys|{owner_kind}|{owner_id}|{field}|{version}").into_bytes())
}

/// Keyring slot: `aio-ops/v1/slot|{slot}|{mk_id or sk_id}`.
///
/// # Errors
/// [`CryptoError::BadAad`] for an empty or `|`-containing component.
pub fn slot(slot: &str, key_id: &str) -> Result<Vec<u8>, CryptoError> {
    check(&[slot, key_id])?;
    Ok(format!("aio-ops/v1/slot|{slot}|{key_id}").into_bytes())
}

/// Import session payload: `aio-ops/v1/import|{import_id}`.
///
/// # Errors
/// [`CryptoError::BadAad`] for an empty or `|`-containing id.
pub fn import(import_id: &str) -> Result<Vec<u8>, CryptoError> {
    check(&[import_id])?;
    Ok(format!("aio-ops/v1/import|{import_id}").into_bytes())
}
