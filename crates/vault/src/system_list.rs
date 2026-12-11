//! Metadata of the system credentials, for `GET /api/vault/system`: owner
//! kind, owner id, field, version and time only. Neither query selects a value
//! or a wrapped key, so the list is the same whatever the Vault state.

use std::collections::BTreeMap;

use aio_ops_db::sqlx::{self, SqliteConnection};

/// The newest version of one system credential field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCredentialMeta {
    pub owner_kind: String,
    pub owner_id: String,
    pub field: String,
    pub version: i64,
    /// Unix seconds when the newest version was written.
    pub updated_at: i64,
    /// True when the newest version still sits in the stub (`sealed_secrets`).
    pub on_stub: bool,
}

/// Every field held in `vault_system_secrets` or the stub's `sealed_secrets`,
/// once, with its newest version (the Vault's row wins a tie), ordered by
/// owner kind, owner id and field.
///
/// # Errors
/// The database error.
pub async fn list(db: &mut SqliteConnection) -> Result<Vec<SystemCredentialMeta>, sqlx::Error> {
    let vault = sqlx::query!(
        "SELECT owner_kind, owner_id, field, version, created_at FROM vault_system_secrets"
    )
    .fetch_all(&mut *db)
    .await?;
    let stub = sqlx::query!(
        r#"SELECT owner_kind AS "owner_kind!", owner_id AS "owner_id!", field AS "field!",
                  version AS "version!: i64", created_at
           FROM sealed_secrets
           WHERE owner_kind IS NOT NULL AND owner_id IS NOT NULL AND field IS NOT NULL
             AND version IS NOT NULL"#
    )
    .fetch_all(&mut *db)
    .await?;
    let rows = vault
        .into_iter()
        .map(|r| {
            (
                r.owner_kind,
                r.owner_id,
                r.field,
                r.version,
                r.created_at,
                false,
            )
        })
        .chain(stub.into_iter().map(|r| {
            (
                r.owner_kind,
                r.owner_id,
                r.field,
                r.version,
                r.created_at,
                true,
            )
        }));
    let mut newest: BTreeMap<(String, String, String), SystemCredentialMeta> = BTreeMap::new();
    for (owner_kind, owner_id, field, version, updated_at, on_stub) in rows {
        let key = (owner_kind, owner_id, field);
        let replace = newest
            .get(&key)
            .is_none_or(|m| version > m.version || (version == m.version && m.on_stub && !on_stub));
        if replace {
            let (owner_kind, owner_id, field) = key.clone();
            newest.insert(
                key,
                SystemCredentialMeta {
                    owner_kind,
                    owner_id,
                    field,
                    version,
                    updated_at,
                    on_stub,
                },
            );
        }
    }
    Ok(newest.into_values().collect())
}

/// True while any system credential row is still held by the stub, i.e. not
/// yet protected by the Vault's system key.
///
/// # Errors
/// The database error.
pub async fn any_on_stub(db: &mut SqliteConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar!(r#"SELECT EXISTS (SELECT 1 FROM sealed_secrets) AS "any!: bool""#)
        .fetch_one(db)
        .await
}
