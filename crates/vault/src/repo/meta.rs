//! `vault_meta`: the single row describing the Vault's state.

use aio_ops_db::sqlx::{self, SqliteConnection};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaState {
    NotSetUp,
    NeedsRecoveryKit,
    Ready,
}

impl MetaState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotSetUp => "not_set_up",
            Self::NeedsRecoveryKit => "needs_recovery_kit",
            Self::Ready => "ready",
        }
    }

    fn parse(s: &str) -> Result<Self, sqlx::Error> {
        match s {
            "not_set_up" => Ok(Self::NotSetUp),
            "needs_recovery_kit" => Ok(Self::NeedsRecoveryKit),
            "ready" => Ok(Self::Ready),
            other => Err(sqlx::Error::Decode(
                format!("unknown vault state {other:?}").into(),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaRow {
    pub state: MetaState,
    /// `auto` or `passphrase`.
    pub mode: String,
    pub mk_id: String,
    pub sk_id: String,
    pub mk_verifier: Vec<u8>,
    pub recovery_kit_at: Option<i64>,
    pub created_at: i64,
}

pub async fn get(db: &mut SqliteConnection) -> Result<Option<MetaRow>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT state, mode, mk_id, sk_id, mk_verifier, recovery_kit_at, created_at \
         FROM vault_meta WHERE id = 1"
    )
    .fetch_optional(db)
    .await?;
    row.map(|r| {
        Ok(MetaRow {
            state: MetaState::parse(&r.state)?,
            mode: r.mode,
            mk_id: r.mk_id,
            sk_id: r.sk_id,
            mk_verifier: r.mk_verifier,
            recovery_kit_at: r.recovery_kit_at,
            created_at: r.created_at,
        })
    })
    .transpose()
}

/// Fails when the row already exists (the table holds exactly one row).
pub async fn insert(db: &mut SqliteConnection, row: &MetaRow) -> Result<(), sqlx::Error> {
    let state = row.state.as_str();
    sqlx::query!(
        "INSERT INTO vault_meta \
         (id, state, mode, mk_id, sk_id, mk_verifier, recovery_kit_at, created_at) \
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
        state,
        row.mode,
        row.mk_id,
        row.sk_id,
        row.mk_verifier,
        row.recovery_kit_at,
        row.created_at
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn set_state(db: &mut SqliteConnection, state: MetaState) -> Result<(), sqlx::Error> {
    let state = state.as_str();
    sqlx::query!("UPDATE vault_meta SET state = ? WHERE id = 1", state)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn set_recovery_kit_at(db: &mut SqliteConnection, at: i64) -> Result<(), sqlx::Error> {
    sqlx::query!("UPDATE vault_meta SET recovery_kit_at = ? WHERE id = 1", at)
        .execute(db)
        .await?;
    Ok(())
}

/// Whether any keyring slot or stored value exists. With no meta row, that
/// is a damaged Vault, never a fresh one (ruling C43).
pub async fn has_vault_rows(db: &mut SqliteConnection) -> Result<bool, sqlx::Error> {
    let found = sqlx::query_scalar!(
        "SELECT (EXISTS (SELECT 1 FROM vault_keyring) \
                 OR EXISTS (SELECT 1 FROM vault_values)) AS \"found!: bool\""
    )
    .fetch_one(db)
    .await?;
    Ok(found)
}
