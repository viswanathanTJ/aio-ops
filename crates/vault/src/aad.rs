//! Associated-data builders. Each ciphertext is bound to where it lives, so moving
//! it to another row, key, environment, version or slot makes decryption fail.
//! The byte strings are fixed by the design spec (section 5.1); never change them.

/// Project value: `aio-ops/v1/value|{key_id}|{env_id or "shared"}|{version}`.
#[must_use]
pub fn value(key_id: &str, env_id: Option<&str>, version: u32) -> Vec<u8> {
    let env = env_id.unwrap_or("shared");
    format!("aio-ops/v1/value|{key_id}|{env}|{version}").into_bytes()
}

/// Project DEK wrapper: `aio-ops/v1/dek|{value_row_id}|{mk_id}`.
#[must_use]
pub fn dek(value_row_id: &str, mk_id: &str) -> Vec<u8> {
    format!("aio-ops/v1/dek|{value_row_id}|{mk_id}").into_bytes()
}

/// System value: `aio-ops/v1/sys|{owner_kind}|{owner_id}|{field}|{version}`.
#[must_use]
pub fn sys(owner_kind: &str, owner_id: &str, field: &str, version: u32) -> Vec<u8> {
    format!("aio-ops/v1/sys|{owner_kind}|{owner_id}|{field}|{version}").into_bytes()
}

/// Keyring slot: `aio-ops/v1/slot|{slot}|{mk_id or sk_id}`.
#[must_use]
pub fn slot(slot: &str, key_id: &str) -> Vec<u8> {
    format!("aio-ops/v1/slot|{slot}|{key_id}").into_bytes()
}

/// Import session payload: `aio-ops/v1/import|{import_id}`.
#[must_use]
pub fn import(import_id: &str) -> Vec<u8> {
    format!("aio-ops/v1/import|{import_id}").into_bytes()
}
