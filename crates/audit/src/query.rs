//! Filtered reads of `audit_log`: newest-first pages and an oldest-first
//! export stream.

use std::sync::Arc;

use futures_util::{
    StreamExt, TryStreamExt,
    stream::{self, BoxStream},
};
use sqlx::{QueryBuilder, Row, Sqlite};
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

/// Runs `q`; returns the decodable entries and how many rows were read. An
/// undecodable row is skipped: `verify` reports it.
async fn fetch(
    audit: &Audit,
    mut q: QueryBuilder<Sqlite>,
) -> Result<(Vec<StoredEntry>, usize, Option<i64>), AuditError> {
    let rows = q.build().fetch_all(&audit.pool).await?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        match StoredEntry::decode(row) {
            Some(e) => entries.push(e),
            None => {
                let seq: i64 = row.try_get("seq").unwrap_or_default();
                tracing::warn!(seq, "audit row cannot be decoded");
            }
        }
    }
    let last_seq = rows.last().and_then(|r| r.try_get("seq").ok());
    Ok((entries, rows.len(), last_seq))
}

impl Audit {
    /// Up to `limit` entries matching `f`, newest first.
    pub async fn page(&self, f: &AuditFilter, limit: u32) -> Result<Vec<StoredEntry>, AuditError> {
        let q = f.select(None, true, i64::from(limit))?;
        Ok(fetch(self, q).await?.0)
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
                let q = f.select(Some(after), false, BATCH)?;
                let (entries, read, last_seq) = fetch(&audit, q).await?;
                let next = match last_seq {
                    Some(s) if read as i64 == BATCH => Some(s),
                    _ => None,
                };
                Ok(Some((entries, (audit, f, next))))
            },
        );
        batches
            .map_ok(|b| stream::iter(b.into_iter().map(Ok)))
            .try_flatten()
            .boxed()
    }
}
