//! SQLite repositories for the vault tables. Every function takes the caller's
//! connection (the caller holds `BEGIN IMMEDIATE` for writes) and holds
//! ciphertext only: no plaintext type appears here.

pub mod imports;
pub mod keyring;
pub mod keys;
pub mod meta;
pub mod projects;
pub mod system;
pub mod values;
