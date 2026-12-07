//! `vault_values`: versioned ciphertext rows. Rows are append-only.

use aio_ops_db::sqlx::{self, SqliteConnection};

/// A row to append. `version` comes from [`next_version`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewValue {
    pub id: String,
    pub key_id: String,
    /// `None` is the shared layer.
    pub env_id: Option<String>,
    pub version: u32,
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub mk_id: String,
    pub fp: Vec<u8>,
    pub is_empty: bool,
    pub is_placeholder: bool,
    pub tombstone: bool,
    /// `ui`, `cli`, `import`, `restore`, `rotate` or `connector_import`.
    pub source: String,
    pub restored_from_version: Option<u32>,
    pub created_at: i64,
    pub created_by: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValueRow {
    pub id: String,
    pub key_id: String,
    pub env_id: Option<String>,
    pub version: u32,
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub mk_id: String,
    pub fp: Vec<u8>,
    pub is_empty: bool,
    pub is_placeholder: bool,
    pub tombstone: bool,
    pub source: String,
    pub restored_from_version: Option<u32>,
    pub created_at: i64,
    pub created_by: String,
}

/// A version's metadata, without ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValueMeta {
    pub id: String,
    pub version: u32,
    pub is_empty: bool,
    pub is_placeholder: bool,
    pub tombstone: bool,
    pub source: String,
    pub restored_from_version: Option<u32>,
    pub created_at: i64,
    pub created_by: String,
}

fn ver(v: i64) -> Result<u32, sqlx::Error> {
    u32::try_from(v).map_err(|e| sqlx::Error::Decode(Box::new(e)))
}

pub async fn insert(db: &mut SqliteConnection, v: &NewValue) -> Result<ValueRow, sqlx::Error> {
    let version = i64::from(v.version);
    let restored = v.restored_from_version.map(i64::from);
    sqlx::query!(
        "INSERT INTO vault_values \
         (id, key_id, env_id, version, ciphertext, wrapped_dek, mk_id, fp, is_empty, \
          is_placeholder, tombstone, source, restored_from_version, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        v.id,
        v.key_id,
        v.env_id,
        version,
        v.ciphertext,
        v.wrapped_dek,
        v.mk_id,
        v.fp,
        v.is_empty,
        v.is_placeholder,
        v.tombstone,
        v.source,
        restored,
        v.created_at,
        v.created_by
    )
    .execute(db)
    .await?;
    Ok(ValueRow {
        id: v.id.clone(),
        key_id: v.key_id.clone(),
        env_id: v.env_id.clone(),
        version: v.version,
        ciphertext: v.ciphertext.clone(),
        wrapped_dek: v.wrapped_dek.clone(),
        mk_id: v.mk_id.clone(),
        fp: v.fp.clone(),
        is_empty: v.is_empty,
        is_placeholder: v.is_placeholder,
        tombstone: v.tombstone,
        source: v.source.clone(),
        restored_from_version: v.restored_from_version,
        created_at: v.created_at,
        created_by: v.created_by.clone(),
    })
}

macro_rules! value_row {
    ($r:expr) => {{
        let r = $r;
        Ok(ValueRow {
            id: r.id,
            key_id: r.key_id,
            env_id: r.env_id,
            version: ver(r.version)?,
            ciphertext: r.ciphertext,
            wrapped_dek: r.wrapped_dek,
            mk_id: r.mk_id,
            fp: r.fp,
            is_empty: r.is_empty,
            is_placeholder: r.is_placeholder,
            tombstone: r.tombstone,
            source: r.source,
            restored_from_version: r.restored_from_version.map(ver).transpose()?,
            created_at: r.created_at,
            created_by: r.created_by,
        })
    }};
}

/// The highest version of the key in the layer (`None` = shared).
pub async fn current(
    db: &mut SqliteConnection,
    key_id: &str,
    env_id: Option<&str>,
) -> Result<Option<ValueRow>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT id AS \"id!\", key_id, env_id, version, ciphertext, wrapped_dek, mk_id, fp, \
                is_empty AS \"is_empty!: bool\", is_placeholder AS \"is_placeholder!: bool\", \
                tombstone AS \"tombstone!: bool\", source, restored_from_version, \
                created_at, created_by \
         FROM vault_values WHERE key_id = ? AND env_id IS ? \
         ORDER BY version DESC LIMIT 1",
        key_id,
        env_id
    )
    .fetch_optional(db)
    .await?;
    row.map(|r| value_row!(r)).transpose()
}

pub async fn at_version(
    db: &mut SqliteConnection,
    key_id: &str,
    env_id: Option<&str>,
    version: u32,
) -> Result<Option<ValueRow>, sqlx::Error> {
    let version = i64::from(version);
    let row = sqlx::query!(
        "SELECT id AS \"id!\", key_id, env_id, version, ciphertext, wrapped_dek, mk_id, fp, \
                is_empty AS \"is_empty!: bool\", is_placeholder AS \"is_placeholder!: bool\", \
                tombstone AS \"tombstone!: bool\", source, restored_from_version, \
                created_at, created_by \
         FROM vault_values WHERE key_id = ? AND env_id IS ? AND version = ?",
        key_id,
        env_id,
        version
    )
    .fetch_optional(db)
    .await?;
    row.map(|r| value_row!(r)).transpose()
}

/// Version metadata, newest first.
pub async fn versions(
    db: &mut SqliteConnection,
    key_id: &str,
    env_id: Option<&str>,
) -> Result<Vec<ValueMeta>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT id AS \"id!\", version, is_empty AS \"is_empty!: bool\", \
                is_placeholder AS \"is_placeholder!: bool\", tombstone AS \"tombstone!: bool\", \
                source, restored_from_version, created_at, created_by \
         FROM vault_values WHERE key_id = ? AND env_id IS ? ORDER BY version DESC",
        key_id,
        env_id
    )
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(ValueMeta {
                id: r.id,
                version: ver(r.version)?,
                is_empty: r.is_empty,
                is_placeholder: r.is_placeholder,
                tombstone: r.tombstone,
                source: r.source,
                restored_from_version: r.restored_from_version.map(ver).transpose()?,
                created_at: r.created_at,
                created_by: r.created_by,
            })
        })
        .collect()
}

/// One above the highest stored version, or 1 for a new layer.
pub async fn next_version(
    db: &mut SqliteConnection,
    key_id: &str,
    env_id: Option<&str>,
) -> Result<u32, sqlx::Error> {
    let max = sqlx::query_scalar!(
        "SELECT MAX(version) FROM vault_values WHERE key_id = ? AND env_id IS ?",
        key_id,
        env_id
    )
    .fetch_one(db)
    .await?;
    ver(max.unwrap_or(0) + 1)
}

/// The top version of every layer of every live `secret`-kind key, skipping
/// layers whose top version is a tombstone. Newest `created_at` first.
pub async fn current_secrets(db: &mut SqliteConnection) -> Result<Vec<ValueRow>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT v.id AS \"id!\", v.key_id, v.env_id, v.version, v.ciphertext, v.wrapped_dek, \
                v.mk_id, v.fp, v.is_empty AS \"is_empty!: bool\", \
                v.is_placeholder AS \"is_placeholder!: bool\", \
                v.tombstone AS \"tombstone!: bool\", v.source, v.restored_from_version, \
                v.created_at, v.created_by \
         FROM vault_values v JOIN vault_keys k ON k.id = v.key_id \
         WHERE k.kind = 'secret' AND k.deleted_at IS NULL AND v.tombstone = 0 \
           AND v.version = ( \
               SELECT MAX(w.version) FROM vault_values w \
               WHERE w.key_id = v.key_id AND w.env_id IS v.env_id) \
         ORDER BY v.created_at DESC, v.id DESC"
    )
    .fetch_all(db)
    .await?;
    rows.into_iter().map(|r| value_row!(r)).collect()
}
