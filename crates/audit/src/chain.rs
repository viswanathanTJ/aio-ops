//! Append and verify the hash-chained `audit_log` table.

use std::sync::Arc;

use aio_ops_core::Clock;
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};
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
    pool: SqlitePool,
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
    summary: Value,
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

fn format_ts(t: OffsetDateTime) -> Result<String, time::error::Format> {
    t.to_offset(UtcOffset::UTC).format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z"
    ))
}

impl Audit {
    #[must_use]
    pub fn new(pool: SqlitePool, key: Arc<LocalKey>, clock: Arc<dyn Clock>) -> Self {
        Self { pool, key, clock }
    }

    /// Appends `e` to the chain and returns its `seq`.
    pub async fn append(&self, e: AuditEntry) -> Result<i64, AuditError> {
        let ts = format_ts(self.clock.now())?;
        let summary_text = canonical_json(&e.summary);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let last = sqlx::query!(
            r#"SELECT seq AS "seq!: i64", hash AS "hash!: Vec<u8>" FROM audit_log ORDER BY seq DESC LIMIT 1"#
        )
        .fetch_optional(&mut *tx)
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
            summary: e.summary.clone(),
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
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(seq)
    }

    /// Recomputes the whole chain in `seq` order, stopping at the first bad row.
    ///
    /// A row that cannot even be decoded (NULL or wrongly typed column, bad
    /// JSON in `summary`) is a tampered row like any other: the report has
    /// `ok: false` and `first_bad_seq` set. `Err` is for database failures.
    pub async fn verify(&self) -> Result<VerifyReport, AuditError> {
        let mut rows = sqlx::query(
            "SELECT seq, ts, actor_kind, actor_id, ip, user_agent, action, \
                    target, summary, result, prev_hash, hash \
             FROM audit_log ORDER BY seq",
        )
        .fetch(&self.pool);
        let mut expected_prev = ZERO_HASH.to_vec();
        let mut checked = 0u64;
        while let Some(row) = rows.try_next().await? {
            checked += 1;
            let seq: i64 = row.try_get("seq")?;
            let good = match StoredRow::decode(&row) {
                Some(r) => {
                    let fields = RowFields {
                        seq,
                        ts: &r.ts,
                        actor_kind: &r.actor_kind,
                        actor_id: r.actor_id.as_deref(),
                        ip: r.ip.as_deref(),
                        user_agent: r.user_agent.as_deref(),
                        action: &r.action,
                        target: r.target.as_deref(),
                        summary: r.summary,
                        result: &r.result,
                        prev_hash: &r.prev_hash,
                    };
                    let ok = r.prev_hash == expected_prev
                        && r.hash.len() == 32
                        && fields.hash(&self.key).as_slice() == r.hash;
                    if ok {
                        expected_prev = r.hash;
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
                });
            }
        }
        Ok(VerifyReport {
            ok: true,
            checked,
            first_bad_seq: None,
        })
    }
}

/// An `audit_log` row as read back; `decode` fails on anything off-schema.
struct StoredRow {
    ts: String,
    actor_kind: String,
    actor_id: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    action: String,
    target: Option<String>,
    summary: Value,
    result: String,
    prev_hash: Vec<u8>,
    hash: Vec<u8>,
}

impl StoredRow {
    fn decode(row: &SqliteRow) -> Option<Self> {
        let summary: String = row.try_get("summary").ok()?;
        Some(Self {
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
