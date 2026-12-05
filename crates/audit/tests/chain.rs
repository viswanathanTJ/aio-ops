use std::sync::Arc;

use aio_ops_audit::{ActorKind, Audit, AuditEntry, AuditResult, LocalKey, VerifyReport};
use aio_ops_core::SystemClock;
use aio_ops_db::sqlx::{self, SqlitePool};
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
            first_bad_seq: None
        }
    );
    append3(&audit).await;
    assert_eq!(
        audit.verify().await.unwrap(),
        VerifyReport {
            ok: true,
            checked: 3,
            first_bad_seq: None
        }
    );
}

#[tokio::test]
async fn tamper_detected_at_seq() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET action = 'evil' WHERE seq = 2")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let r = audit.verify().await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, Some(2));
}

#[tokio::test]
async fn recomputed_plain_sha_forgery_detected() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    // Attacker rewrites row 2 and recomputes its hash without the key.
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&pool)
        .await
        .unwrap();
    let forged = Sha256::digest(b"forged").to_vec();
    sqlx::query("UPDATE audit_log SET action = 'evil', hash = ? WHERE seq = 2")
        .bind(forged)
        .execute(&pool)
        .await
        .unwrap();
    let r = audit.verify().await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, Some(2));
}

#[tokio::test]
async fn deleted_row_detected() {
    let (_d, pool, audit) = setup().await;
    append3(&audit).await;
    sqlx::query("DROP TRIGGER audit_no_delete")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_log WHERE seq = 2")
        .execute(&pool)
        .await
        .unwrap();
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
            first_bad_seq: None
        }
    );
}
