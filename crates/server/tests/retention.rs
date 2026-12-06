//! The audit retention job.

mod common;

use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
use aio_ops_auth::settings;
use aio_ops_server::{AppState, retention};
use common::{FakeClock, state_with_clock};
use serde_json::json;

fn entry(n: usize) -> AuditEntry {
    AuditEntry {
        actor_kind: ActorKind::System,
        actor_id: None,
        ip: None,
        user_agent: None,
        action: format!("test.row.{n}"),
        target: None,
        summary: json!({ "n": n }),
        result: AuditResult::Ok,
    }
}

async fn seqs(st: &AppState) -> Vec<i64> {
    aio_ops_db::sqlx::query_scalar("SELECT seq FROM audit_log ORDER BY seq")
        .fetch_all(&st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn run_once_uses_the_setting_and_clock() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), "https://ops.example.com", clock.clone()).await;
    let mut c = st.db.acquire().await.unwrap();
    settings::set_audit_retention_days(&mut c, 30)
        .await
        .unwrap();
    drop(c);
    st.audit.append(entry(1)).await.unwrap();
    clock.advance(31 * 86400);
    st.audit.append(entry(2)).await.unwrap();

    let report = retention::run_once(&st).await.unwrap().unwrap();
    assert_eq!(report.deleted, 1);
    assert_eq!(report.anchor_seq, 2);
    assert_eq!(seqs(&st).await, vec![2, 3]);
    assert!(retention::run_once(&st).await.unwrap().is_none());
    assert!(st.audit.verify().await.unwrap().ok);
}

/// "Keep forever" written as a huge number must not panic the daily job:
/// it is clamped to the 36500-day maximum, so nothing is pruned early.
#[tokio::test]
async fn a_huge_retention_setting_is_clamped() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), "https://ops.example.com", clock.clone()).await;
    let mut c = st.db.acquire().await.unwrap();
    settings::set_audit_retention_days(&mut c, i64::MAX / 2)
        .await
        .unwrap();
    drop(c);
    st.audit.append(entry(1)).await.unwrap();
    clock.advance(366 * 86400);
    st.audit.append(entry(2)).await.unwrap();

    // 366 days old is far inside the clamped retention: nothing is pruned.
    assert!(retention::run_once(&st).await.unwrap().is_none());
    assert_eq!(seqs(&st).await, vec![1, 2]);
}
