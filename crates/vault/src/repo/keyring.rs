//! `vault_keyring`: wrapped MK/SK copies per unlock slot.

use aio_ops_db::sqlx::{self, SqliteConnection};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Unlock,
    Passphrase,
    Recovery,
}

impl Slot {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unlock => "unlock",
            Self::Passphrase => "passphrase",
            Self::Recovery => "recovery",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKindTag {
    Mk,
    Sk,
}

impl KeyKindTag {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mk => "mk",
            Self::Sk => "sk",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotRow {
    pub key_id: String,
    pub wrapped: Vec<u8>,
    /// KDF parameters as JSON; only the passphrase slot has them.
    pub kdf: Option<String>,
    pub created_at: i64,
    pub created_by: String,
}

/// Stores a wrapped key. The same (slot, kind, key id) is replaced.
pub async fn put(
    db: &mut SqliteConnection,
    slot: Slot,
    kind: KeyKindTag,
    key_id: &str,
    wrapped: &[u8],
    by: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    put_with_kdf(db, slot, kind, key_id, wrapped, None, by, now).await
}

#[expect(clippy::too_many_arguments, reason = "mirrors the table's columns")]
pub async fn put_with_kdf(
    db: &mut SqliteConnection,
    slot: Slot,
    kind: KeyKindTag,
    key_id: &str,
    wrapped: &[u8],
    kdf: Option<&str>,
    by: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    let (slot, kind) = (slot.as_str(), kind.as_str());
    sqlx::query!(
        "INSERT OR REPLACE INTO vault_keyring \
         (slot, key_kind, key_id, wrapped, kdf, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        slot,
        kind,
        key_id,
        wrapped,
        kdf,
        now,
        by
    )
    .execute(db)
    .await?;
    Ok(())
}

/// The newest entry for the slot and kind.
pub async fn get(
    db: &mut SqliteConnection,
    slot: Slot,
    kind: KeyKindTag,
) -> Result<Option<SlotRow>, sqlx::Error> {
    let (slot, kind) = (slot.as_str(), kind.as_str());
    let row = sqlx::query!(
        "SELECT key_id, wrapped, kdf, created_at, created_by FROM vault_keyring \
         WHERE slot = ? AND key_kind = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
        slot,
        kind
    )
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| SlotRow {
        key_id: r.key_id,
        wrapped: r.wrapped,
        kdf: r.kdf,
        created_at: r.created_at,
        created_by: r.created_by,
    }))
}

/// Removes every entry of the slot and kind.
pub async fn delete(
    db: &mut SqliteConnection,
    slot: Slot,
    kind: KeyKindTag,
) -> Result<(), sqlx::Error> {
    let (slot, kind) = (slot.as_str(), kind.as_str());
    sqlx::query!(
        "DELETE FROM vault_keyring WHERE slot = ? AND key_kind = ?",
        slot,
        kind
    )
    .execute(db)
    .await?;
    Ok(())
}
