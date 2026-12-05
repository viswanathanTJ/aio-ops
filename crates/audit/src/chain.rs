//! Append and verify the hash-chained `audit_log` table.

use std::sync::Arc;

use aio_ops_core::Clock;
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;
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
    #[error("stored audit row is malformed: {0}")]
    Malformed(String),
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
    pub async fn verify(&self) -> Result<VerifyReport, AuditError> {
        let mut rows = sqlx::query!(
            r#"SELECT seq AS "seq!: i64", ts, actor_kind, actor_id, ip, user_agent, action,
                      target, summary, result, prev_hash, hash
               FROM audit_log ORDER BY seq"#
        )
        .fetch(&self.pool);
        let mut expected_prev = ZERO_HASH.to_vec();
        let mut checked = 0u64;
        while let Some(r) = rows.try_next().await? {
            checked += 1;
            let summary: Value = serde_json::from_str(&r.summary)
                .map_err(|e| AuditError::Malformed(format!("seq {}: summary: {e}", r.seq)))?;
            let fields = RowFields {
                seq: r.seq,
                ts: &r.ts,
                actor_kind: &r.actor_kind,
                actor_id: r.actor_id.as_deref(),
                ip: r.ip.as_deref(),
                user_agent: r.user_agent.as_deref(),
                action: &r.action,
                target: r.target.as_deref(),
                summary,
                result: &r.result,
                prev_hash: &r.prev_hash,
            };
            let good = r.prev_hash == expected_prev && fields.hash(&self.key).as_slice() == r.hash;
            if !good {
                return Ok(VerifyReport {
                    ok: false,
                    checked,
                    first_bad_seq: Some(r.seq),
                });
            }
            expected_prev = r.hash;
        }
        Ok(VerifyReport {
            ok: true,
            checked,
            first_bad_seq: None,
        })
    }
}
