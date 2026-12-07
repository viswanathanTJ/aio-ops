// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Encrypted Vault core. T1 provides the SQLite repositories; later tasks add
//! crypto, the keyring and `VaultStore` on top.

pub mod aad;
pub mod crypto;
pub mod flags;
pub mod keyring;
pub mod kit;
pub mod repo;
pub mod unlock;
