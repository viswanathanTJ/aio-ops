//! `vault_values`: versioned ciphertext rows. Rows are append-only.

use aio_ops_db::sqlx::{self, SqliteConnection};
use futures_util::{Stream, StreamExt};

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

/// A current secret-kind value for the redaction feed: only the columns that
/// open it, and its `created_at` for the feed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedRow {
    pub id: String,
    pub key_id: String,
    /// `None` is the shared layer.
    pub env_id: Option<String>,
    pub version: u32,
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub mk_id: String,
    pub created_at: i64,
}

/// The top version of every layer of the `secret`-kind keys that are live
/// (`deleted` false) or soft-deleted (`deleted` true), skipping layers whose
/// top version is a tombstone, newest `created_at` first. A deleted key's
/// value stays in the feed (deleting a key revokes nothing) but ranks below
/// every live one. Rows stream one at a time, so the feed never holds every
/// sealed row at once.
pub fn feed_rows(
    db: &mut SqliteConnection,
    deleted: bool,
) -> impl Stream<Item = Result<FeedRow, sqlx::Error>> + Send + '_ {
    sqlx::query!(
        "SELECT v.id AS \"id!\", v.key_id, v.env_id, v.version, v.ciphertext, v.wrapped_dek, \
                v.mk_id, v.created_at \
         FROM vault_values v JOIN vault_keys k ON k.id = v.key_id \
         WHERE k.kind = 'secret' AND v.tombstone = 0 AND (k.deleted_at IS NOT NULL) = ?1 \
           AND v.version = ( \
               SELECT MAX(w.version) FROM vault_values w \
               WHERE w.key_id = v.key_id \
                 AND COALESCE(w.env_id, '') = COALESCE(v.env_id, '')) \
         ORDER BY v.created_at DESC, v.id DESC",
        deleted
    )
    .fetch(db)
    .map(|r| {
        let r = r?;
        Ok(FeedRow {
            id: r.id,
            key_id: r.key_id,
            env_id: r.env_id,
            version: ver(r.version)?,
            ciphertext: r.ciphertext,
            wrapped_dek: r.wrapped_dek,
            mk_id: r.mk_id,
            created_at: r.created_at,
        })
    })
}

/// The top version of one layer of a key, for the key list. The ciphertext
/// halves are present only for `plain` keys and only when asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerRow {
    pub id: String,
    pub key_id: String,
    /// `None` is the shared layer.
    pub env_id: Option<String>,
    /// The environment's slug; `None` for the shared layer.
    pub env_slug: Option<String>,
    pub version: u32,
    pub mk_id: String,
    pub is_empty: bool,
    pub is_placeholder: bool,
    pub tombstone: bool,
    pub created_at: i64,
    pub created_by: String,
    /// The writer's username when `created_by` is `user:{id}` of a known user.
    pub created_by_name: Option<String>,
    pub ciphertext: Option<Vec<u8>>,
    pub wrapped_dek: Option<Vec<u8>>,
}

/// The current (highest) version of every layer of every live key of the
/// project, in one query: the shared layer and the layers of live (not
/// removed) environments, only `env_id`'s when it is given, only `key_id`'s
/// layers when it is given. With `with_plain`, `plain` keys' rows carry
/// their ciphertext.
///
/// The query returns ONE row: every layer as a JSON array, built by SQLite's
/// `json_group_array` and parsed with serde. sqlx 0.9's SQLite driver costs
/// about 2-3 µs per column per row (each row is copied through its worker
/// thread), so 5,000 layers x 14 columns took 18-35 ms of the key list's
/// 50 ms budget, against about 5 ms for one JSON row (measured on the release
/// binary, task C50). Blobs travel as hex (`plain` keys only, ciphertext
/// never plaintext). The order is applied here, not trusted from the
/// aggregate: the key, then the shared layer, then environment position and
/// slug.
///
/// "Current" is "no higher version of the same layer" (`NOT EXISTS`): one
/// probe of `vault_values_version` past this row's version, where a
/// correlated `MAX(version)` re-read every version of the layer.
pub async fn current_layers(
    db: &mut SqliteConnection,
    project_id: &str,
    env_id: Option<&str>,
    key_id: Option<&str>,
    with_plain: bool,
) -> Result<Vec<LayerRow>, sqlx::Error> {
    /// One layer as `json_array` lays it out (see the query).
    type Wire = (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<i64>,
        i64,
        String,
        i64,
        i64,
        i64,
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let (json,): (String,) = sqlx::query_as(
        "SELECT json_group_array(json_array( \
                v.id, v.key_id, v.env_id, e.slug, e.position, v.version, v.mk_id, \
                v.is_empty, v.is_placeholder, v.tombstone, v.created_at, v.created_by, \
                u.username, \
                CASE WHEN ?1 AND k.kind = 'plain' THEN hex(v.ciphertext) END, \
                CASE WHEN ?1 AND k.kind = 'plain' THEN hex(v.wrapped_dek) END)) \
         FROM vault_values v \
         JOIN vault_keys k ON k.id = v.key_id \
         LEFT JOIN vault_environments e ON e.id = v.env_id \
         LEFT JOIN users u ON substr(v.created_by, 1, 5) = 'user:' \
                          AND u.id = substr(v.created_by, 6) \
         WHERE k.project_id = ?2 AND k.deleted_at IS NULL \
           AND (?4 IS NULL OR v.key_id = ?4) \
           AND (v.env_id IS NULL \
                OR (e.removed_at IS NULL AND (?3 IS NULL OR v.env_id = ?3))) \
           AND NOT EXISTS ( \
               SELECT 1 FROM vault_values w \
               WHERE w.key_id = v.key_id \
                 AND COALESCE(w.env_id, '') = COALESCE(v.env_id, '') \
                 AND w.version > v.version)",
    )
    .bind(with_plain)
    .bind(project_id)
    .bind(env_id)
    .bind(key_id)
    .fetch_one(db)
    .await?;
    // A serde error can quote the row it failed on: log and return a fixed
    // message, never the error's text.
    let wire: Vec<Wire> = serde_json::from_str(&json).map_err(|_| {
        tracing::error!("vault layers: the JSON row did not parse");
        sqlx::Error::Decode("vault layers: the JSON row did not parse".into())
    })?;
    drop(json);
    let mut rows = wire
        .into_iter()
        .map(|w| {
            let (id, key_id, env_id, env_slug, position, version, mk_id) =
                (w.0, w.1, w.2, w.3, w.4, w.5, w.6);
            let row = LayerRow {
                id,
                key_id,
                env_id,
                env_slug,
                version: ver(version)?,
                mk_id,
                is_empty: w.7 != 0,
                is_placeholder: w.8 != 0,
                tombstone: w.9 != 0,
                created_at: w.10,
                created_by: w.11,
                created_by_name: w.12,
                ciphertext: w.13.as_deref().map(unhex).transpose()?,
                wrapped_dek: w.14.as_deref().map(unhex).transpose()?,
            };
            Ok((position, row))
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    // The key, then the shared layer (no position) first, then position and
    // slug: what `ORDER BY v.key_id, e.position, e.slug` gave.
    rows.sort_by(|(pa, a), (pb, b)| {
        (a.key_id.as_str(), pa, a.env_slug.as_deref()).cmp(&(
            b.key_id.as_str(),
            pb,
            b.env_slug.as_deref(),
        ))
    });
    Ok(rows.into_iter().map(|(_, r)| r).collect())
}

/// SQLite's `hex()` text back to bytes.
fn unhex(s: &str) -> Result<Vec<u8>, sqlx::Error> {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'A'..=b'F' => Some(c - b'A' + 10),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(sqlx::Error::Decode("odd hex length".into()));
    }
    pairs
        .iter()
        .map(|&[h, l]| match (nib(h), nib(l)) {
            (Some(h), Some(l)) => Ok(h << 4 | l),
            _ => Err(sqlx::Error::Decode("bad hex digit".into())),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::unhex;

    #[test]
    fn unhex_decodes_sqlite_hex_and_refuses_the_rest() {
        assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
        assert_eq!(unhex("00FF7f0a").unwrap(), vec![0x00, 0xff, 0x7f, 0x0a]);
        assert_eq!(unhex("aBcD").unwrap(), vec![0xab, 0xcd]);
        assert!(unhex("ABC").is_err(), "odd length");
        assert!(unhex("0G").is_err(), "non-hex digit");
        assert!(unhex("zz").is_err(), "non-hex digits");
        assert!(unhex("é0").is_err(), "non-ASCII");
    }
}
