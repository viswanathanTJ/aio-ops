//! Append and verify the hash-chained `audit_log` table.

use std::sync::Arc;

use aio_ops_core::Clock;
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, SqlitePool, sqlite::SqliteRow};
use time::{OffsetDateTime, UtcOffset, macros::format_description};

use crate::{canonical::canonical_json, key::LocalKey};

const ZERO_HASH: [u8; 32] = [0; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Cli,
    System,
    Anonymous,
}

impl ActorKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Cli => "cli",
            Self::System => "system",
            Self::Anonymous => "anonymous",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    Ok,
    Denied,
    Error,
}

impl AuditResult {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub actor_kind: ActorKind,
    pub actor_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub summary: Value,
    pub result: AuditResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyReport {
    pub ok: bool,
    /// Rows examined, including the first bad one when verification stops.
    pub checked: u64,
    pub first_bad_seq: Option<i64>,
    /// The `seq` the walk started from after pruning, `None` for a log that
    /// has never been pruned.
    pub anchor_seq: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("could not format timestamp: {0}")]
    Time(#[from] time::error::Format),
}

/// Appends to and verifies the audit log.
pub struct Audit {
    pub(crate) pool: SqlitePool,
    key: Arc<LocalKey>,
    clock: Arc<dyn Clock>,
}

/// Everything in a row except `hash`, as hashed.
struct RowFields<'a> {
    seq: i64,
    ts: &'a str,
    actor_kind: &'a str,
    actor_id: Option<&'a str>,
    ip: Option<&'a str>,
    user_agent: Option<&'a str>,
    action: &'a str,
    target: Option<&'a str>,
    summary: &'a Value,
    result: &'a str,
    prev_hash: &'a [u8],
}

impl RowFields<'_> {
    fn canonical(&self) -> String {
        canonical_json(&json!({
            "seq": self.seq,
            "ts": self.ts,
            "actor_kind": self.actor_kind,
            "actor_id": self.actor_id,
            "ip": self.ip,
            "user_agent": self.user_agent,
            "action": self.action,
            "target": self.target,
            "summary": self.summary,
            "result": self.result,
            "prev_hash": hex::encode(self.prev_hash),
        }))
    }

    fn hash(&self, key: &LocalKey) -> [u8; 32] {
        key.hmac(&[self.prev_hash, self.canonical().as_bytes()])
    }
}

impl<'a> From<&'a StoredEntry> for RowFields<'a> {
    fn from(r: &'a StoredEntry) -> Self {
        Self {
            seq: r.seq,
            ts: &r.ts,
            actor_kind: &r.actor_kind,
            actor_id: r.actor_id.as_deref(),
            ip: r.ip.as_deref(),
            user_agent: r.user_agent.as_deref(),
            action: &r.action,
            target: r.target.as_deref(),
            summary: &r.summary,
            result: &r.result,
            prev_hash: &r.prev_hash,
        }
    }
}

pub(crate) fn format_ts(t: OffsetDateTime) -> Result<String, time::error::Format> {
    t.to_offset(UtcOffset::UTC).format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z"
    ))
}

/// Renders `t` in the stored `ts` format (UTC, microseconds), so a bound
/// compares correctly against the column as text.
pub fn normalize_ts(t: OffsetDateTime) -> Result<String, AuditError> {
    Ok(format_ts(t)?)
}

impl Audit {
    #[must_use]
    pub fn new(pool: SqlitePool, key: Arc<LocalKey>, clock: Arc<dyn Clock>) -> Self {
        Self { pool, key, clock }
    }

    /// Appends `e` to the chain in its own transaction and returns its `seq`.
    pub async fn append(&self, e: AuditEntry) -> Result<i64, AuditError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let seq = self.append_in(&mut tx, e).await?;
        tx.commit().await?;
        Ok(seq)
    }

    /// Appends `e` inside the caller's transaction, which must be
    /// `BEGIN IMMEDIATE` so that the read of the chain tip and the insert are
    /// not interleaved with another writer. The row exists only if the caller
    /// commits.
    pub async fn append_in(
        &self,
        db: &mut SqliteConnection,
        e: AuditEntry,
    ) -> Result<i64, AuditError> {
        let ts = format_ts(self.clock.now())?;
        let summary_text = canonical_json(&e.summary);
        let last = sqlx::query!(
            r#"SELECT seq AS "seq!: i64", hash AS "hash!: Vec<u8>" FROM audit_log ORDER BY seq DESC LIMIT 1"#
        )
        .fetch_optional(&mut *db)
        .await?;
        let (seq, prev_hash) = match last {
            Some(r) => (r.seq + 1, r.hash),
            None => (1, ZERO_HASH.to_vec()),
        };
        let actor_kind = e.actor_kind.as_str();
        let result = e.result.as_str();
        let fields = RowFields {
            seq,
            ts: &ts,
            actor_kind,
            actor_id: e.actor_id.as_deref(),
            ip: e.ip.as_deref(),
            user_agent: e.user_agent.as_deref(),
            action: &e.action,
            target: e.target.as_deref(),
            summary: &e.summary,
            result,
            prev_hash: &prev_hash,
        };
        let hash = fields.hash(&self.key).to_vec();
        sqlx::query!(
            "INSERT INTO audit_log \
             (seq, ts, actor_kind, actor_id, ip, user_agent, action, target, summary, result, prev_hash, hash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            seq,
            ts,
            actor_kind,
            e.actor_id,
            e.ip,
            e.user_agent,
            e.action,
            e.target,
            summary_text,
            result,
            prev_hash,
            hash,
        )
        .execute(&mut *db)
        .await?;
        Ok(seq)
    }

    /// Recomputes the chain in `seq` order, stopping at the first bad row.
    ///
    /// Without an `audit.pruned` row the first row must have `seq` 1 and a
    /// zero `prev_hash`. Otherwise the newest `audit.pruned` row names the
    /// anchor: the first remaining row must have exactly that `seq` and hash.
    ///
    /// A row that cannot even be decoded (NULL or wrongly typed column, bad
    /// JSON in `summary`) is a tampered row like any other: the report has
    /// `ok: false` and `first_bad_seq` set. `Err` is for database failures.
    ///
    /// The anchor and the whole walk are read in ONE read transaction, a
    /// single snapshot, so a `prune` that commits meanwhile can neither move
    /// the anchor under the walk nor delete rows from it (T2-a).
    pub async fn verify(&self) -> Result<VerifyReport, AuditError> {
        let mut tx = self.pool.begin().await?;
        let report = self.verify_in(&mut tx).await?;
        tx.rollback().await?;
        Ok(report)
    }

    /// [`Self::verify`] on `db`, which must be a transaction so both reads
    /// share one snapshot.
    async fn verify_in(&self, db: &mut SqliteConnection) -> Result<VerifyReport, AuditError> {
        self.verify_between(db, std::future::ready(())).await
    }

    /// [`Self::verify_in`] with `between` awaited after the anchor read and
    /// before the walk, so a test can commit a prune in that gap.
    async fn verify_between(
        &self,
        db: &mut SqliteConnection,
        between: impl Future<Output = ()>,
    ) -> Result<VerifyReport, AuditError> {
        let anchor = match Self::newest_anchor(&mut *db).await? {
            Ok(a) => a,
            Err(bad_seq) => {
                return Ok(VerifyReport {
                    ok: false,
                    checked: 0,
                    first_bad_seq: Some(bad_seq),
                    anchor_seq: None,
                });
            }
        };
        between.await;
        self.walk(db, anchor).await
    }

    /// Recomputes the chain from `anchor` (`None`: from seq 1).
    async fn walk(
        &self,
        db: &mut SqliteConnection,
        anchor: Option<Anchor>,
    ) -> Result<VerifyReport, AuditError> {
        let anchor_seq = anchor.as_ref().map(|a| a.seq);
        let mut rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM audit_log ORDER BY seq"
        )))
        .fetch(&mut *db);
        // `None` until the first row: an anchored walk trusts the stored
        // `prev_hash` of its first row, which is pinned by the anchor hash.
        let mut expected_prev = anchor.is_none().then(|| ZERO_HASH.to_vec());
        let mut checked = 0u64;
        while let Some(row) = rows.try_next().await? {
            checked += 1;
            let seq: i64 = row.try_get("seq")?;
            let first = checked == 1;
            let good = match StoredEntry::decode(&row) {
                Some(r) => {
                    let placed = if !first {
                        true
                    } else {
                        match &anchor {
                            Some(a) => r.seq == a.seq && r.hash == a.hash,
                            None => r.seq == 1,
                        }
                    };
                    let ok = placed
                        && expected_prev.as_ref().is_none_or(|p| *p == r.prev_hash)
                        && r.hash.len() == 32
                        && RowFields::from(&r).hash(&self.key).as_slice() == r.hash;
                    if ok {
                        expected_prev = Some(r.hash);
                    }
                    ok
                }
                None => false,
            };
            if !good {
                return Ok(VerifyReport {
                    ok: false,
                    checked,
                    first_bad_seq: Some(seq),
                    anchor_seq,
                });
            }
        }
        // `checked == 0` with an anchor cannot happen: the `audit.pruned` row
        // that names the anchor is itself a row, so the walk reads at least one.
        Ok(VerifyReport {
            ok: true,
            checked,
            first_bad_seq: None,
            anchor_seq,
        })
    }

    /// The anchor in the newest `audit.pruned` row, `Ok(None)` when the log was
    /// never pruned, or `Err(seq)` when that row is unreadable.
    async fn newest_anchor(
        db: &mut SqliteConnection,
    ) -> Result<Result<Option<Anchor>, i64>, AuditError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM audit_log WHERE action = 'audit.pruned' \
             ORDER BY seq DESC LIMIT 1"
        )))
        .fetch_optional(db)
        .await?;
        let Some(row) = row else { return Ok(Ok(None)) };
        let seq: i64 = row.try_get("seq")?;
        let anchor = StoredEntry::decode(&row).and_then(|r| {
            let hash = hex::decode(r.summary.get("anchor_hash")?.as_str()?).ok()?;
            Some(Anchor {
                seq: r.summary.get("anchor_seq")?.as_i64()?,
                hash,
            })
        });
        Ok(anchor.map(Some).ok_or(seq))
    }
}

struct Anchor {
    seq: i64,
    hash: Vec<u8>,
}

/// Column list every reader of `audit_log` selects, in `StoredEntry` order.
pub(crate) const COLUMNS: &str = "seq, ts, actor_kind, actor_id, ip, user_agent, action, \
                                  target, summary, result, prev_hash, hash";

/// An `audit_log` row as read back.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEntry {
    pub seq: i64,
    pub ts: String,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub summary: Value,
    pub result: String,
    pub prev_hash: Vec<u8>,
    pub hash: Vec<u8>,
}

impl StoredEntry {
    /// The one decoder for verify, page and stream. `None` on anything
    /// off-schema, which verify reports as a bad row.
    pub(crate) fn decode(row: &SqliteRow) -> Option<Self> {
        let summary: String = row.try_get("summary").ok()?;
        Some(Self {
            seq: row.try_get("seq").ok()?,
            ts: row.try_get("ts").ok()?,
            actor_kind: row.try_get("actor_kind").ok()?,
            actor_id: row.try_get("actor_id").ok()?,
            ip: row.try_get("ip").ok()?,
            user_agent: row.try_get("user_agent").ok()?,
            action: row.try_get("action").ok()?,
            target: row.try_get("target").ok()?,
            summary: serde_json::from_str(&summary).ok()?,
            result: row.try_get("result").ok()?,
            prev_hash: row.try_get("prev_hash").ok()?,
            hash: row.try_get("hash").ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct TestClock(Mutex<OffsetDateTime>);

    impl Clock for TestClock {
        fn now(&self) -> OffsetDateTime {
            *self.0.lock().unwrap()
        }
    }

    fn day(n: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap() + time::Duration::days(n)
    }

    fn entry(action: &str) -> AuditEntry {
        AuditEntry {
            actor_kind: ActorKind::System,
            actor_id: None,
            ip: None,
            user_agent: None,
            action: action.to_owned(),
            target: None,
            summary: json!({}),
            result: AuditResult::Ok,
        }
    }

    /// A prune that commits between verify's anchor read and its walk must
    /// not show up in the walk (T2-a): both read one snapshot.
    #[tokio::test]
    async fn verify_ignores_a_prune_that_commits_mid_walk() {
        let dir = tempfile::tempdir().unwrap();
        let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let clock = Arc::new(TestClock(Mutex::new(day(0))));
        let audit = Audit::new(pool.clone(), key, clock.clone());
        for d in [0, 1, 2, 40, 41] {
            *clock.0.lock().unwrap() = day(d);
            audit.append(entry("a.b")).await.unwrap();
        }
        // First prune: rows 1-3 go, row 4 anchors.
        *clock.0.lock().unwrap() = day(42);
        audit.prune(day(30)).await.unwrap().unwrap();

        let mut tx = pool.begin().await.unwrap();
        // A second prune commits between the anchor read and the walk: it
        // deletes row 4 and moves the anchor.
        let report = audit
            .verify_between(&mut tx, async {
                audit.prune(day(41)).await.unwrap().unwrap();
            })
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.anchor_seq, Some(4));
        // A fresh verify sees the new, consistent state.
        let fresh = audit.verify().await.unwrap();
        assert!(fresh.ok, "{fresh:?}");
        assert_eq!(fresh.anchor_seq, Some(5));
    }
}
