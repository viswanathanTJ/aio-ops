use std::sync::{Arc, Mutex};

use aio_ops_audit::{
    ActorKind, Audit, AuditEntry, AuditResult, LocalKey, NO_DELETE_TRIGGER_SQL, PruneReport,
    canonical_json,
};
use aio_ops_core::Clock;
use aio_ops_db::sqlx::{self, SqlitePool};
use serde_json::json;
use time::{Duration, OffsetDateTime};

/// A clock that only moves when told to.
struct FakeClock(Mutex<OffsetDateTime>);

impl FakeClock {
    fn set_day(&self, day: i64) {
        *self.0.lock().unwrap() =
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap() + Duration::days(day);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn day(n: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap() + Duration::days(n)
}

struct Env {
    _dir: tempfile::TempDir,
    pool: SqlitePool,
    audit: Audit,
    clock: Arc<FakeClock>,
    key: Arc<LocalKey>,
}

async fn setup() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
    let clock = Arc::new(FakeClock(Mutex::new(day(0))));
    let audit = Audit::new(pool.clone(), key.clone(), clock.clone());
    Env {
        _dir: dir,
        pool,
        audit,
        clock,
        key,
    }
}

fn entry(n: usize) -> AuditEntry {
    AuditEntry {
        actor_kind: ActorKind::User,
        actor_id: Some("u1".into()),
        ip: None,
        user_agent: None,
        action: format!("test.action.{n}"),
        target: None,
        summary: json!({ "n": n }),
        result: AuditResult::Ok,
    }
}

/// Appends rows `from..=to` at `at_day`.
async fn append_at(env: &Env, at_day: i64, from: usize, to: usize) {
    env.clock.set_day(at_day);
    for n in from..=to {
        env.audit.append(entry(n)).await.unwrap();
    }
}

/// Rows 1-5 on day 0, rows 6-8 on day 400.
async fn aged(env: &Env) {
    append_at(env, 0, 1, 5).await;
    append_at(env, 400, 6, 8).await;
}

async fn count(env: &Env) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&env.pool)
        .await
        .unwrap()
}

async fn exec(env: &Env, sql: &'static str) {
    sqlx::query(sql).execute(&env.pool).await.unwrap();
}

async fn drop_delete_trigger(env: &Env) {
    exec(env, "DROP TRIGGER audit_no_delete").await;
}

#[tokio::test]
async fn prune_deletes_old_rows_and_verify_passes_from_anchor() {
    let env = setup().await;
    aged(&env).await;
    let report = env.audit.prune(day(35)).await.unwrap().unwrap();
    assert_eq!(report.deleted, 5);
    assert_eq!(report.anchor_seq, 6);
    assert_eq!(report.pruned_seq, 9);
    let (action, summary): (String, String) =
        sqlx::query_as("SELECT action, summary FROM audit_log WHERE seq = 9")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(action, "audit.pruned");
    let summary: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(summary["anchor_seq"], 6);
    assert_eq!(summary["anchor_hash"], report.anchor_hash);
    assert_eq!(summary["deleted"], 5);
    assert!(summary["cutoff"].is_string());
    let v = env.audit.verify().await.unwrap();
    assert!(v.ok);
    assert_eq!(v.checked, 4);
    assert_eq!(v.anchor_seq, Some(6));
    assert_eq!(v.first_bad_seq, None);
}

#[tokio::test]
async fn deleting_past_the_anchor_is_detected() {
    let env = setup().await;
    aged(&env).await;
    env.audit.prune(day(35)).await.unwrap().unwrap();
    drop_delete_trigger(&env).await;
    exec(&env, "DELETE FROM audit_log WHERE seq = 6").await;
    let v = env.audit.verify().await.unwrap();
    assert!(!v.ok);
    assert_eq!(v.first_bad_seq, Some(7));
}

#[tokio::test]
async fn deleting_the_pruned_row_and_everything_before_is_detected() {
    let env = setup().await;
    aged(&env).await;
    env.audit.prune(day(35)).await.unwrap().unwrap();
    append_at(&env, 401, 10, 11).await;
    drop_delete_trigger(&env).await;
    exec(&env, "DELETE FROM audit_log WHERE seq BETWEEN 6 AND 9").await;
    let v = env.audit.verify().await.unwrap();
    assert!(!v.ok);
    assert_eq!(v.first_bad_seq, Some(10));
}

#[tokio::test]
async fn empty_log_verifies_ok() {
    let env = setup().await;
    let v = env.audit.verify().await.unwrap();
    assert!(v.ok);
    assert_eq!(v.checked, 0);
    assert_eq!(v.anchor_seq, None);
}

#[tokio::test]
async fn tampered_pruned_row_is_detected() {
    let env = setup().await;
    aged(&env).await;
    env.audit.prune(day(35)).await.unwrap().unwrap();
    exec(&env, "DROP TRIGGER audit_no_update").await;
    exec(
        &env,
        "UPDATE audit_log SET summary = json_set(summary, '$.deleted', 0) WHERE seq = 9",
    )
    .await;
    let v = env.audit.verify().await.unwrap();
    assert!(!v.ok);
    assert_eq!(v.first_bad_seq, Some(9));
}

#[tokio::test]
async fn prune_never_removes_the_newest_row() {
    let env = setup().await;
    append_at(&env, 0, 1, 3).await;
    let report = env.audit.prune(day(500)).await.unwrap().unwrap();
    assert_eq!(report.deleted, 2);
    assert_eq!(report.anchor_seq, 3);
    assert!(env.audit.verify().await.unwrap().ok);
}

#[tokio::test]
async fn prune_with_nothing_old_writes_no_row() {
    let env = setup().await;
    aged(&env).await;
    assert_eq!(env.audit.prune(day(-1)).await.unwrap(), None);
    assert_eq!(count(&env).await, 8);
}

#[tokio::test]
async fn prune_of_an_empty_log_is_none() {
    let env = setup().await;
    assert_eq!(env.audit.prune(day(0)).await.unwrap(), None);
    assert_eq!(count(&env).await, 0);
}

#[tokio::test]
async fn delete_trigger_is_restored_after_prune() {
    let env = setup().await;
    aged(&env).await;
    env.audit.prune(day(35)).await.unwrap().unwrap();
    let err = sqlx::query("DELETE FROM audit_log WHERE seq = 6")
        .execute(&env.pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"), "{err}");
}

#[tokio::test]
async fn second_prune_uses_the_latest_anchor() {
    let env = setup().await;
    aged(&env).await;
    env.audit.prune(day(35)).await.unwrap().unwrap();
    append_at(&env, 800, 10, 12).await;
    let second: PruneReport = env.audit.prune(day(435)).await.unwrap().unwrap();
    assert_eq!(second.anchor_seq, 10);
    let v = env.audit.verify().await.unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.anchor_seq, Some(second.anchor_seq));
}

#[tokio::test]
async fn fresh_log_verifies_from_seq_one() {
    let env = setup().await;
    // A forged first row at seq 5 with a correct HMAC over a zero prev_hash.
    let prev = [0u8; 32];
    let ts = "2027-01-01T00:00:00.000000Z";
    let canonical = canonical_json(&json!({
        "seq": 5, "ts": ts, "actor_kind": "system", "actor_id": null, "ip": null,
        "user_agent": null, "action": "x", "target": null, "summary": {},
        "result": "ok", "prev_hash": hex::encode(prev),
    }));
    let hash = env.key.hmac(&[&prev, canonical.as_bytes()]);
    sqlx::query(
        "INSERT INTO audit_log (seq, ts, actor_kind, action, summary, result, prev_hash, hash) \
         VALUES (5, ?, 'system', 'x', '{}', 'ok', ?, ?)",
    )
    .bind(ts)
    .bind(prev.to_vec())
    .bind(hash.to_vec())
    .execute(&env.pool)
    .await
    .unwrap();
    let v = env.audit.verify().await.unwrap();
    assert!(!v.ok);
    assert_eq!(v.first_bad_seq, Some(5));
}

#[tokio::test]
async fn trigger_constant_matches_the_migration() {
    let env = setup().await;
    let sql: String =
        sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name = 'audit_no_delete'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(sql, NO_DELETE_TRIGGER_SQL);
}
