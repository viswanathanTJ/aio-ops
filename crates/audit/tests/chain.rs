use std::sync::Arc;

use aio_ops_audit::{
    ActorKind, Audit, AuditEntry, AuditResult, LocalKey, VerifyReport, canonical_json,
};
use aio_ops_core::SystemClock;
use aio_ops_db::sqlx::{self, Row, SqlitePool};
use serde_json::json;
use sha2::{Digest, Sha256};

async fn setup() -> (tempfile::TempDir, SqlitePool, Audit) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
    let audit = Audit::new(pool.clone(), key, Arc::new(SystemClock));
    (dir, pool, audit)
}

fn entry(n: usize) -> AuditEntry {
    AuditEntry {
        actor_kind: ActorKind::User,
        actor_id: Some("u1".into()),
        ip: Some("203.0.113.7".into()),
        user_agent: None,
        action: format!("test.action.{n}"),
        target: None,
        summary: json!({"b": n, "a": {"y": 1, "x": [1, 2]}}),
        result: AuditResult::Ok,
    }
}

async fn append3(audit: &Audit) {
    for n in 1..=3 {
        assert_eq!(audit.append(entry(n)).await.unwrap(), n as i64);
    }
}

#[tokio::test]
async fn chain_of_three_verifies() {
    let (_d, _p, audit) = setup().await;
    assert_eq!(
        audit.verify().await.unwrap(),
        VerifyReport {
            ok: true,
            checked: 0,
            first_bad_seq: None,
            anchor_seq: None
        }
    );
    append3(&audit).await;
    assert_eq!(
        audit.verify().await.unwrap(),
        VerifyReport {
            ok: true,
            checked: 3,
            first_bad_seq: None,
            anchor_seq: None
        }
    );
}

#[tokio::test]
async fn tamper_detected_at_seq() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET action = 'evil' WHERE seq = 2")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    )
    .execute(&mut *c)
    .await
    .unwrap();
    drop(c);
    let r = audit.verify().await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, Some(2));
}

async fn restore_update_trigger(conn: &mut sqlx::SqliteConnection) {
    sqlx::query(
        "CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    )
    .execute(conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn recomputed_plain_sha_forgery_detected() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET action = 'evil' WHERE seq = 2")
        .execute(&mut *c)
        .await
        .unwrap();
    // Attacker recomputes row 2's hash exactly as the real scheme does, but
    // with plain SHA-256 instead of HMAC under the local key.
    let row = sqlx::query(
        "SELECT seq, ts, actor_kind, actor_id, ip, user_agent, action, target, summary, \
         result, prev_hash FROM audit_log WHERE seq = 2",
    )
    .fetch_one(&mut *c)
    .await
    .unwrap();
    let prev_hash: Vec<u8> = row.get("prev_hash");
    let summary: serde_json::Value =
        serde_json::from_str(&row.get::<String, _>("summary")).unwrap();
    let canonical = canonical_json(&json!({
        "seq": row.get::<i64, _>("seq"),
        "ts": row.get::<String, _>("ts"),
        "actor_kind": row.get::<String, _>("actor_kind"),
        "actor_id": row.get::<Option<String>, _>("actor_id"),
        "ip": row.get::<Option<String>, _>("ip"),
        "user_agent": row.get::<Option<String>, _>("user_agent"),
        "action": row.get::<String, _>("action"),
        "target": row.get::<Option<String>, _>("target"),
        "summary": summary,
        "result": row.get::<String, _>("result"),
        "prev_hash": hex::encode(&prev_hash),
    }));
    let mut sha = Sha256::new();
    sha.update(&prev_hash);
    sha.update(canonical.as_bytes());
    sqlx::query("UPDATE audit_log SET hash = ? WHERE seq = 2")
        .bind(sha.finalize().to_vec())
        .execute(&mut *c)
        .await
        .unwrap();
    restore_update_trigger(&mut c).await;
    drop(c);
    let r = audit.verify().await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, Some(2));
}

#[tokio::test]
async fn wrong_key_fails_at_seq_1() {
    let (dir, pool, audit) = setup().await;
    append3(&audit).await;
    let other = Arc::new(LocalKey::load_or_create(&dir.path().join("other.key")).unwrap());
    let audit_b = Audit::new(pool, other, Arc::new(SystemClock));
    assert_eq!(
        audit_b.verify().await.unwrap(),
        VerifyReport {
            ok: false,
            checked: 1,
            first_bad_seq: Some(1),
            anchor_seq: None
        }
    );
}

#[tokio::test]
async fn deleted_row_detected() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DROP TRIGGER audit_no_delete")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_log WHERE seq = 2")
        .execute(&mut *c)
        .await
        .unwrap();
    drop(c);
    let r = audit.verify().await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, Some(3));
}

#[tokio::test]
async fn updates_blocked_by_trigger() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let err = sqlx::query("UPDATE audit_log SET action = 'evil' WHERE seq = 1")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_keep_chain() {
    let (_d, _p, audit) = setup().await;
    let audit = Arc::new(audit);
    let tasks = (0..20).map(|n| {
        let a = audit.clone();
        tokio::spawn(async move { a.append(entry(n)).await.unwrap() })
    });
    let mut seqs: Vec<i64> = futures_util::future::join_all(tasks)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=20).collect::<Vec<_>>());
    assert_eq!(
        audit.verify().await.unwrap(),
        VerifyReport {
            ok: true,
            checked: 20,
            first_bad_seq: None,
            anchor_seq: None
        }
    );
}

async fn assert_bad_at(audit: &Audit, seq: i64) {
    assert_eq!(
        audit.verify().await.unwrap(),
        VerifyReport {
            ok: false,
            checked: seq as u64,
            first_bad_seq: Some(seq),
            anchor_seq: None
        }
    );
}

#[tokio::test]
async fn malformed_summary_json_is_a_bad_row_not_an_error() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET summary = '{not json' WHERE seq = 2")
        .execute(&mut *c)
        .await
        .unwrap();
    restore_update_trigger(&mut c).await;
    drop(c);
    assert_bad_at(&audit, 2).await;
}

#[tokio::test]
async fn wrong_hash_length_is_a_bad_row() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET hash = x'abcd' WHERE seq = 3")
        .execute(&mut *c)
        .await
        .unwrap();
    restore_update_trigger(&mut c).await;
    drop(c);
    assert_bad_at(&audit, 3).await;
}

#[tokio::test]
async fn null_and_wrong_typed_fields_are_bad_rows() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    let mut c = pool.acquire().await.unwrap();
    // Rebuild the table without NOT NULL / CHECK so corrupt rows can exist.
    for stmt in [
        "ALTER TABLE audit_log RENAME TO audit_log_old",
        "CREATE TABLE audit_log (seq INTEGER PRIMARY KEY, ts, actor_kind, actor_id, ip, \
         user_agent, action, target, summary, result, prev_hash, hash)",
        "INSERT INTO audit_log SELECT * FROM audit_log_old",
        "DROP TABLE audit_log_old",
        "UPDATE audit_log SET summary = NULL WHERE seq = 2",
        "UPDATE audit_log SET hash = 7 WHERE seq = 3",
    ] {
        sqlx::query(stmt).execute(&mut *c).await.unwrap();
    }
    drop(c);
    assert_bad_at(&audit, 2).await;

    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DELETE FROM audit_log WHERE seq = 2")
        .execute(&mut *c)
        .await
        .unwrap();
    drop(c);
    // seq 3 now has a wrong-typed hash and a broken prev link.
    assert_eq!(
        audit.verify().await.unwrap(),
        VerifyReport {
            ok: false,
            checked: 2,
            first_bad_seq: Some(3),
            anchor_seq: None
        }
    );
}

#[tokio::test]
async fn append_in_rolls_back_with_the_callers_transaction() {
    let (_d, pool, audit) = setup().await;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    audit.append_in(&mut tx, entry(1)).await.unwrap();
    drop(tx);
    assert_eq!(audit.verify().await.unwrap().checked, 0);

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(audit.append_in(&mut tx, entry(1)).await.unwrap(), 1);
    tx.commit().await.unwrap();
    let report = audit.verify().await.unwrap();
    assert!(report.ok);
    assert_eq!(report.checked, 1);
}
