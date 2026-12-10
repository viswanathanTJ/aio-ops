//! Master key (MK) and system key (SK), wrapped per slot under the unlock key (UK)
//! or the recovery key (RK).
//!
//! Writers take the caller's connection; the caller holds `BEGIN IMMEDIATE` and
//! appends the audit row in the same transaction.

use aio_ops_db::sqlx::{self, SqliteConnection};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::aad;
use crate::crypto::{INFO_FP, INFO_KEK, INFO_SKEK, Key32, derive, open, seal};
pub use crate::repo::keyring::Slot;
use crate::repo::keyring::{self as slots, KeyKindTag};
use crate::repo::meta::{self, MetaRow, MetaState};

/// A keyring operation failed. Never carries key bytes.
#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    /// The unlock key does not open this Vault (for example a restored database).
    #[error("the unlock key does not open this vault")]
    WrongUnlockKey,
    /// The recovery key does not open this Vault.
    #[error("the recovery key does not open this vault")]
    WrongRecoveryKey,
    /// The Vault is already initialised.
    #[error("the vault is already initialised")]
    AlreadyInitialised,
    /// There is no Vault to operate on.
    #[error("the vault is not set up")]
    NotSetUp,
    /// The Vault has no recovery slot (no kit was ever generated).
    #[error("the vault has no recovery kit")]
    NoRecoveryKit,
    /// A keyring row is missing or malformed.
    #[error("the vault keyring is damaged")]
    Corrupt,
    /// Database failure.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// The unwrapped MK and SK. Zeroized on drop; never `Clone` or `Serialize`.
pub struct Keys {
    mk_id: String,
    sk_id: String,
    mk: Key32,
    sk: Key32,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys")
            .field("mk_id", &self.mk_id)
            .field("sk_id", &self.sk_id)
            .finish_non_exhaustive()
    }
}

impl Keys {
    /// ULID of the master key.
    #[must_use]
    pub fn mk_id(&self) -> &str {
        &self.mk_id
    }

    /// ULID of the system key.
    #[must_use]
    pub fn sk_id(&self) -> &str {
        &self.sk_id
    }

    /// Project-value KEK derived from the MK.
    #[must_use]
    pub fn kek(&self) -> Key32 {
        derive(&self.mk, INFO_KEK)
    }

    /// Fingerprint key derived from the MK.
    #[must_use]
    pub fn fpk(&self) -> Key32 {
        derive(&self.mk, INFO_FP)
    }

    /// System KEK derived from the SK.
    #[must_use]
    pub fn skek(&self) -> Key32 {
        derive(&self.sk, INFO_SKEK)
    }

    /// `HMAC-SHA256(KEK, "verify")`, stored to detect a wrong unlock key.
    ///
    /// # Panics
    /// Never in practice: HMAC accepts a 32-byte key.
    #[must_use]
    pub fn verifier(&self) -> [u8; 32] {
        let kek = self.kek();
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(kek.expose())
            .expect("HMAC accepts any key length");
        mac.update(b"verify");
        mac.finalize().into_bytes().into()
    }

    fn matches(&self, stored: &[u8]) -> bool {
        self.verifier().as_slice().ct_eq(stored).into()
    }
}

fn wrap(parent: &Key32, slot: Slot, key_id: &str, key: &Key32) -> Result<Vec<u8>, KeyringError> {
    let aad = aad::slot(slot.as_str(), key_id).map_err(|_| KeyringError::Corrupt)?;
    Ok(seal(parent, &aad, key.expose()))
}

async fn put_pair(
    db: &mut SqliteConnection,
    slot: Slot,
    parent: &Key32,
    keys: &Keys,
    now: i64,
    by: &str,
) -> Result<(), KeyringError> {
    for (kind, id, key) in [
        (KeyKindTag::Mk, &keys.mk_id, &keys.mk),
        (KeyKindTag::Sk, &keys.sk_id, &keys.sk),
    ] {
        let wrapped = wrap(parent, slot, id, key)?;
        slots::put(db, slot, kind, id, &wrapped, by, now).await?;
    }
    Ok(())
}

/// Unwraps MK and SK from `slot` with `parent`, then checks the verifier.
async fn unwrap(
    db: &mut SqliteConnection,
    row: &MetaRow,
    slot: Slot,
    parent: &Key32,
    wrong: fn() -> KeyringError,
    missing: fn() -> KeyringError,
) -> Result<Keys, KeyringError> {
    let mut out = Vec::with_capacity(2);
    for (kind, id) in [(KeyKindTag::Mk, &row.mk_id), (KeyKindTag::Sk, &row.sk_id)] {
        let entry = slots::get(db, slot, kind).await?.ok_or_else(|| {
            // Only a slot with neither row is "missing"; half a pair is damage.
            if matches!(kind, KeyKindTag::Mk) {
                missing()
            } else {
                KeyringError::Corrupt
            }
        })?;
        if entry.key_id != *id {
            return Err(KeyringError::Corrupt);
        }
        let aad = aad::slot(slot.as_str(), id).map_err(|_| KeyringError::Corrupt)?;
        let plain = open(parent, &aad, &entry.wrapped).map_err(|_| wrong())?;
        out.push(Key32::from_slice(&plain).map_err(|_| KeyringError::Corrupt)?);
    }
    let sk = out.pop().ok_or(KeyringError::Corrupt)?;
    let mk = out.pop().ok_or(KeyringError::Corrupt)?;
    let keys = Keys {
        mk_id: row.mk_id.clone(),
        sk_id: row.sk_id.clone(),
        mk,
        sk,
    };
    if !keys.matches(&row.mk_verifier) {
        return Err(wrong());
    }
    Ok(keys)
}

/// Creates the MK and SK, wraps both under `uk`, and writes the meta row in state
/// `needs_recovery_kit`, mode `auto`.
///
/// # Errors
/// [`KeyringError::AlreadyInitialised`] when a meta row exists;
/// [`KeyringError::Corrupt`] when there is no meta row but keyring or value
/// rows are left (a damaged Vault is never initialised again, ruling C43);
/// [`KeyringError::Db`].
pub async fn init(
    db: &mut SqliteConnection,
    uk: &Key32,
    now: i64,
    by: &str,
) -> Result<Keys, KeyringError> {
    if meta::get(db).await?.is_some() {
        return Err(KeyringError::AlreadyInitialised);
    }
    if meta::has_vault_rows(db).await? {
        return Err(KeyringError::Corrupt);
    }
    let keys = Keys {
        mk_id: ulid::Ulid::generate().to_string(),
        sk_id: ulid::Ulid::generate().to_string(),
        mk: Key32::random(),
        sk: Key32::random(),
    };
    put_pair(db, Slot::Unlock, uk, &keys, now, by).await?;
    meta::insert(
        db,
        &MetaRow {
            state: MetaState::NeedsRecoveryKit,
            mode: "auto".to_owned(),
            mk_id: keys.mk_id.clone(),
            sk_id: keys.sk_id.clone(),
            mk_verifier: keys.verifier().to_vec(),
            recovery_kit_at: None,
            created_at: now,
        },
    )
    .await?;
    Ok(keys)
}

/// Opens the unlock slots with `uk`. `None` when the Vault has no meta row.
///
/// # Errors
/// [`KeyringError::WrongUnlockKey`] when a slot does not open or the verifier differs.
pub async fn load(db: &mut SqliteConnection, uk: &Key32) -> Result<Option<Keys>, KeyringError> {
    let Some(row) = meta::get(db).await? else {
        return Ok(None);
    };
    unwrap(
        db,
        &row,
        Slot::Unlock,
        uk,
        || KeyringError::WrongUnlockKey,
        || KeyringError::Corrupt,
    )
    .await
    .map(Some)
}

/// Wraps MK and SK under the recovery key and marks the Vault `ready`.
///
/// # Errors
/// [`KeyringError::Db`].
pub async fn add_recovery(
    db: &mut SqliteConnection,
    keys: &Keys,
    rk: &Key32,
    now: i64,
    by: &str,
) -> Result<(), KeyringError> {
    put_pair(db, Slot::Recovery, rk, keys, now, by).await?;
    meta::set_state(db, MetaState::Ready).await?;
    meta::set_recovery_kit_at(db, now).await?;
    Ok(())
}

/// Opens the unlock slots with `old_uk` and rewraps them under `new_uk`
/// (`aio-ops vault init --rotate-unlock`). `None` when the Vault has no meta
/// row: there is nothing to rewrap.
///
/// The rewrap replaces the old unlock slot rows: run it on a connection from
/// [`crate::db::secure_conn`] (or after [`crate::db::enable_secure_delete`])
/// and checkpoint after commit, so the old wrapped keys are not left in free
/// pages or the WAL (ruling C42).
///
/// # Errors
/// [`KeyringError::WrongUnlockKey`] when `old_uk` does not open the Vault.
pub async fn rotate_unlock(
    db: &mut SqliteConnection,
    old_uk: &Key32,
    new_uk: &Key32,
    now: i64,
    by: &str,
) -> Result<Option<Keys>, KeyringError> {
    let Some(keys) = load(db, old_uk).await? else {
        return Ok(None);
    };
    put_pair(db, Slot::Unlock, new_uk, &keys, now, by).await?;
    Ok(Some(keys))
}

/// Opens the recovery slots with `rk` and rewraps the unlock slots under `new_uk`.
/// Like [`rotate_unlock`], run it on a [`crate::db::secure_conn`] connection.
///
/// # Errors
/// [`KeyringError::NotSetUp`] without a meta row; [`KeyringError::NoRecoveryKit`]
/// without a recovery slot; [`KeyringError::WrongRecoveryKey`] when `rk` does not
/// open it.
pub async fn recover(
    db: &mut SqliteConnection,
    rk: &Key32,
    new_uk: &Key32,
    now: i64,
    by: &str,
) -> Result<Keys, KeyringError> {
    let row = meta::get(db).await?.ok_or(KeyringError::NotSetUp)?;
    let keys = unwrap(
        db,
        &row,
        Slot::Recovery,
        rk,
        || KeyringError::WrongRecoveryKey,
        || KeyringError::NoRecoveryKit,
    )
    .await?;
    put_pair(db, Slot::Unlock, new_uk, &keys, now, by).await?;
    Ok(keys)
}
