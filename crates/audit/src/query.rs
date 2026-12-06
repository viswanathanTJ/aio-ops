//! Filtered reads of `audit_log`: newest-first pages and an oldest-first
//! export stream.

use std::sync::Arc;

use futures_util::{
    StreamExt, TryStreamExt,
    stream::{self, BoxStream},
};
use sqlx::{QueryBuilder, Row, Sqlite, sqlite::SqliteRow};
use time::OffsetDateTime;

use crate::chain::{ActorKind, Audit, AuditError, COLUMNS, StoredEntry, normalize_ts};

/// Rows fetched per query while streaming.
const BATCH: i64 = 500;

#[derive(Debug, Default, Clone)]
pub struct AuditFilter {
    pub actor_kind: Option<ActorKind>,
    pub actor_id: Option<String>,
    /// Matches an action equal to a prefix or starting with `prefix.`.
    pub action_prefixes: Vec<String>,
    /// Inclusive.
    pub from: Option<OffsetDateTime>,
    /// Exclusive.
    pub to: Option<OffsetDateTime>,
    /// Only rows with a smaller `seq`: the cursor for paging backwards.
    pub before_seq: Option<i64>,
}

impl AuditFilter {
    /// True for `^[a-z_]+(\.[a-z_]+)?$`.
    #[must_use]
    pub fn valid_prefix(p: &str) -> bool {
        let word =
            |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        match p.split_once('.') {
            Some((a, b)) => word(a) && word(b),
            None => word(p),
        }
    }

    fn select(
        &self,
        after_seq: Option<i64>,
        newest_first: bool,
        limit: i64,
    ) -> Result<QueryBuilder<Sqlite>, AuditError> {
        let mut q = QueryBuilder::new(format!("SELECT {COLUMNS} FROM audit_log WHERE 1 = 1"));
        if let Some(k) = self.actor_kind {
            q.push(" AND actor_kind = ").push_bind(k.as_str());
        }
        if let Some(id) = &self.actor_id {
            q.push(" AND actor_id = ").push_bind(id.as_str());
        }
        if !self.action_prefixes.is_empty() {
            q.push(" AND (");
            for (i, p) in self.action_prefixes.iter().enumerate() {
                if i > 0 {
                    q.push(" OR ");
                }
                q.push("action = ").push_bind(p.as_str());
                q.push(" OR substr(action, 1, length(")
                    .push_bind(p.as_str())
                    .push(") + 1) = ")
                    .push_bind(p.as_str())
                    .push(" || '.'");
            }
            q.push(")");
        }
        if let Some(t) = self.from {
            q.push(" AND ts >= ").push_bind(normalize_ts(t)?);
        }
        if let Some(t) = self.to {
            q.push(" AND ts < ").push_bind(normalize_ts(t)?);
        }
        if let Some(s) = self.before_seq {
            q.push(" AND seq < ").push_bind(s);
        }
        if let Some(s) = after_seq {
            q.push(" AND seq > ").push_bind(s);
        }
        q.push(if newest_first {
            " ORDER BY seq DESC LIMIT "
        } else {
            " ORDER BY seq LIMIT "
        });
        q.push_bind(limit);
        Ok(q)
    }
}

/// The decodable entries among `rows`. An undecodable row is skipped and only
/// noted at debug level: `verify` is the authoritative reporter, and a warning
/// per request would flood the log while one tampered row exists.
fn decode_rows(rows: &[SqliteRow]) -> Vec<StoredEntry> {
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        match StoredEntry::decode(row) {
            Some(e) => entries.push(e),
            None => {
                let seq: i64 = row.try_get("seq").unwrap_or_default();
                tracing::debug!(seq, "audit row cannot be decoded");
            }
        }
    }
    entries
}

/// One newest-first page of the log.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    /// The decodable entries read, newest first. Rows that cannot be decoded
    /// are left out, so this can hold fewer than `limit` even when more exist.
    pub entries: Vec<StoredEntry>,
    /// `Some(seq)` when more matching rows exist: pass it as `before_seq` for
    /// the next page. It is the last row *scanned*, decodable or not, so
    /// paging never stalls on a bad row.
    pub next_cursor: Option<i64>,
}

impl Audit {
    /// Up to `limit` entries matching `f`, newest first, with the cursor of
    /// the next page. It reads `limit + 1` rows to learn whether more exist.
    pub async fn page(&self, f: &AuditFilter, limit: u32) -> Result<Page, AuditError> {
        let mut q = f.select(None, true, i64::from(limit) + 1)?;
        let rows = q.build().fetch_all(&self.pool).await?;
        let limit = limit as usize;
        let more = rows.len() > limit;
        let rows = &rows[..rows.len().min(limit)];
        let next_cursor = if more {
            rows.last().map(|r| r.try_get("seq")).transpose()?
        } else {
            None
        };
        Ok(Page {
            entries: decode_rows(rows),
            next_cursor,
        })
    }

    /// Every entry matching `f`, oldest first, for export. It reads in
    /// batches of 500 by `seq`, one short query each, so it holds no
    /// connection between batches.
    pub fn stream(
        self: &Arc<Self>,
        f: AuditFilter,
    ) -> BoxStream<'static, Result<StoredEntry, AuditError>> {
        // State: the cursor, or `None` once the last batch has been read.
        let batches = stream::try_unfold(
            (Arc::clone(self), f, Some(0i64)),
            |(audit, f, cursor)| async move {
                let Some(after) = cursor else {
                    return Ok::<_, AuditError>(None);
                };
                let mut q = f.select(Some(after), false, BATCH)?;
                let rows = q.build().fetch_all(&audit.pool).await?;
                let next = match rows.last() {
                    Some(r) if rows.len() as i64 == BATCH => Some(r.try_get("seq")?),
                    _ => None,
                };
                Ok(Some((decode_rows(&rows), (audit, f, next))))
            },
        );
        batches
            .map_ok(|b| stream::iter(b.into_iter().map(Ok)))
            .try_flatten()
            .boxed()
    }
}
