//! Retention: delete a prefix of the chain and leave a signed anchor behind.

use serde_json::json;
use sqlx::Row;
use time::OffsetDateTime;

use crate::chain::{ActorKind, Audit, AuditEntry, AuditError, AuditResult, normalize_ts};

/// The `audit_no_delete` trigger exactly as `0001_init.sql` creates it (the
/// text SQLite keeps in `sqlite_master`), replayed after a prune.
pub const NO_DELETE_TRIGGER_SQL: &str = "CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub deleted: u64,
    pub anchor_seq: i64,
    /// Hex of the anchor row's hash.
    pub anchor_hash: String,
    /// `seq` of the `audit.pruned` row that records this prune.
    pub pruned_seq: i64,
}

impl Audit {
    /// Deletes every row older than `cutoff` that precedes the first row at or
    /// after it, then records an `audit.pruned` row naming that first row (the
    /// anchor) so verification can start there. The newest row is never
    /// deleted. `Ok(None)` when there is nothing to delete.
    pub async fn prune(&self, cutoff: OffsetDateTime) -> Result<Option<PruneReport>, AuditError> {
        let cutoff_ts = normalize_ts(cutoff)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let bounds = sqlx::query(
            "SELECT \
               (SELECT min(seq) FROM audit_log WHERE ts >= ?1 \
                  OR seq = (SELECT max(seq) FROM audit_log)) AS anchor, \
               (SELECT min(seq) FROM audit_log) AS first",
        )
        .bind(&cutoff_ts)
        .fetch_one(&mut *tx)
        .await?;
        let anchor: Option<i64> = bounds.try_get("anchor")?;
        let first: Option<i64> = bounds.try_get("first")?;
        let (Some(anchor_seq), Some(first)) = (anchor, first) else {
            tx.rollback().await?;
            return Ok(None);
        };
        if anchor_seq <= first {
            tx.rollback().await?;
            return Ok(None);
        }
        let anchor_hash: Vec<u8> = sqlx::query_scalar("SELECT hash FROM audit_log WHERE seq = ?")
            .bind(anchor_seq)
            .fetch_one(&mut *tx)
            .await?;
        let anchor_hash = hex::encode(anchor_hash);
        sqlx::query("DROP TRIGGER audit_no_delete")
            .execute(&mut *tx)
            .await?;
        let deleted = sqlx::query("DELETE FROM audit_log WHERE seq < ?")
            .bind(anchor_seq)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        sqlx::query(NO_DELETE_TRIGGER_SQL).execute(&mut *tx).await?;
        let pruned_seq = self
            .append_in(
                &mut tx,
                AuditEntry {
                    actor_kind: ActorKind::System,
                    actor_id: None,
                    ip: None,
                    user_agent: None,
                    action: "audit.pruned".to_owned(),
                    target: None,
                    summary: json!({
                        "anchor_seq": anchor_seq,
                        "anchor_hash": anchor_hash,
                        "deleted": deleted,
                        "cutoff": cutoff_ts,
                    }),
                    result: AuditResult::Ok,
                },
            )
            .await?;
        tx.commit().await?;
        Ok(Some(PruneReport {
            deleted,
            anchor_seq,
            anchor_hash,
            pruned_seq,
        }))
    }
}
