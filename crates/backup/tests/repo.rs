use aio_ops_backup::repo::{destinations, plans, runs, snapshots};
use aio_ops_backup::{
    DestState, DestinationRow, Provider, RunFinish, RunState, RunTrigger, SELF_PLAN_ID,
    SnapshotRow, ids,
};
use sqlx::SqlitePool;

async fn pool() -> (SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    (pool, dir)
}

fn dest(provider: Provider, label: &str, default_local: bool) -> DestinationRow {
    DestinationRow {
        id: ids::new_id(),
        provider,
        label: label.to_owned(),
        account_hint: None,
        config: r#"{"root_id":0,"name":"aio-ops"}"#.to_owned(),
        secret_fields: "[]".to_owned(),
        is_default_local: default_local,
        auth_state: "ok".to_owned(),
        auth_error: None,
        created_by: "system".to_owned(),
        created_at: 1_000,
    }
}

fn snap(dest_id: &str, restic: char, plan: Option<&str>, time: i64) -> SnapshotRow {
    SnapshotRow {
        id: ids::new_id(),
        destination_id: dest_id.to_owned(),
        restic_id: restic.to_string().repeat(64),
        plan_id: plan.map(str::to_owned),
        run_id: None,
        time,
        paths: "[]".to_owned(),
        tags: "[]".to_owned(),
        bytes_total: Some(10),
        bytes_new: Some(5),
        files: Some(2),
        error_count: 0,
        pinned: false,
        keep_until: None,
        forgotten_at: None,
    }
}

#[tokio::test]
async fn self_plan_seeded_once() {
    let (pool, dir) = pool().await;
    drop(pool);
    // Reopening re-runs the migrator: the seed must not repeat.
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let p = plans::self_plan(&mut c).await.unwrap().unwrap();
    assert_eq!(p.id, SELF_PLAN_ID);
    assert_eq!(p.name, "aio-ops-self");
    assert_eq!(p.cron.as_deref(), Some("15 2 * * *"));
    assert_eq!(
        (p.keep_last, p.keep_daily, p.keep_weekly, p.keep_monthly),
        (0, 7, 4, 6)
    );
    assert!(p.enabled);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_plans")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_plan_sources WHERE kind = 'self'")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        plans::get(&mut c, SELF_PLAN_ID).await.unwrap().unwrap().id,
        SELF_PLAN_ID
    );
    // next_run_at helper
    assert_eq!(
        plans::next_run_at(&mut c, SELF_PLAN_ID).await.unwrap(),
        None
    );
    plans::set_next_run_at(&mut c, SELF_PLAN_ID, Some(42))
        .await
        .unwrap();
    assert_eq!(
        plans::next_run_at(&mut c, SELF_PLAN_ID).await.unwrap(),
        Some(42)
    );
}

#[tokio::test]
async fn destination_roundtrip() {
    let (pool, _d) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    assert!(destinations::default_local(&mut c).await.unwrap().is_none());
    let local = dest(Provider::Local, "local-default", true);
    destinations::insert(&mut c, &local).await.unwrap();
    assert_eq!(
        destinations::default_local(&mut c)
            .await
            .unwrap()
            .unwrap()
            .id,
        local.id
    );
    // A second default local is refused by the partial unique index.
    let dup = dest(Provider::Local, "other", true);
    assert!(destinations::insert(&mut c, &dup).await.is_err());

    let mut s3 = dest(Provider::S3, "offsite", false);
    destinations::insert(&mut c, &s3).await.unwrap();
    assert_eq!(
        destinations::get(&mut c, &s3.id).await.unwrap().unwrap(),
        s3
    );
    s3.label = "offsite-2".to_owned();
    s3.auth_state = "expired".to_owned();
    destinations::update(&mut c, &s3).await.unwrap();
    assert_eq!(
        destinations::get(&mut c, &s3.id).await.unwrap().unwrap(),
        s3
    );
    assert_eq!(destinations::list(&mut c).await.unwrap().len(), 2);

    assert!(destinations::delete(&mut c, &s3.id).await.unwrap());
    assert!(!destinations::delete(&mut c, &s3.id).await.unwrap());
    assert!(destinations::get(&mut c, &s3.id).await.unwrap().is_none());
}

#[test]
fn provider_rejects_oauth_until_m4e() {
    assert_eq!(Provider::parse("s3").unwrap(), Provider::S3);
    for p in ["gdrive", "dropbox", "onedrive", "nope"] {
        assert!(Provider::parse(p).is_err(), "{p}");
    }
}

#[tokio::test]
async fn claim_next_queued_takes_oldest_manual_first() {
    let (pool, _d) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let local = dest(Provider::Local, "local-default", true);
    destinations::insert(&mut c, &local).await.unwrap();
    plans::add_destination(&mut c, SELF_PLAN_ID, &local.id, true)
        .await
        .unwrap();
    assert_eq!(
        plans::destinations_of(&mut c, SELF_PLAN_ID)
            .await
            .unwrap()
            .len(),
        1
    );

    let sched1 = runs::insert_queued(&mut c, SELF_PLAN_ID, RunTrigger::Schedule, None, 100)
        .await
        .unwrap();
    let man_late = runs::insert_queued(&mut c, SELF_PLAN_ID, RunTrigger::Manual, Some("u1"), 300)
        .await
        .unwrap();
    let man_early = runs::insert_queued(&mut c, SELF_PLAN_ID, RunTrigger::Manual, Some("u1"), 200)
        .await
        .unwrap();
    assert_eq!(sched1.state, RunState::Queued);

    let first = runs::claim_next_queued(&mut c, 400).await.unwrap().unwrap();
    assert_eq!(first.id, man_early.id);
    assert_eq!(first.state, RunState::Running);
    assert_eq!(first.started_at, Some(400));
    assert_eq!(
        runs::claim_next_queued(&mut c, 401)
            .await
            .unwrap()
            .unwrap()
            .id,
        man_late.id
    );
    assert_eq!(
        runs::claim_next_queued(&mut c, 402)
            .await
            .unwrap()
            .unwrap()
            .id,
        sched1.id
    );
    assert!(
        runs::claim_next_queued(&mut c, 403)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn interrupted_lists_running_runs() {
    let (pool, _d) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let local = dest(Provider::Local, "local-default", true);
    destinations::insert(&mut c, &local).await.unwrap();
    plans::add_destination(&mut c, SELF_PLAN_ID, &local.id, true)
        .await
        .unwrap();

    let a = runs::insert_queued(&mut c, SELF_PLAN_ID, RunTrigger::Cli, Some("cli:o"), 1)
        .await
        .unwrap();
    let b = runs::insert_queued(&mut c, SELF_PLAN_ID, RunTrigger::Schedule, None, 2)
        .await
        .unwrap();
    assert!(runs::interrupted(&mut c).await.unwrap().is_empty());
    runs::claim_next_queued(&mut c, 10).await.unwrap().unwrap();
    runs::set_running(&mut c, &a.id, "job-1").await.unwrap();
    let list = runs::interrupted(&mut c).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, a.id);
    assert_eq!(list[0].agent_job_id.as_deref(), Some("job-1"));

    runs::set_destination_result(
        &mut c,
        &a.id,
        &local.id,
        DestState::Ok,
        Some(&"a".repeat(64)),
        Some(5),
        Some(12),
        None,
    )
    .await
    .unwrap();
    let rd = runs::destinations_of_run(&mut c, &a.id).await.unwrap();
    assert_eq!((rd.len(), rd[0].state), (1, DestState::Ok));
    assert_eq!(rd[0].duration_ms, Some(12));

    runs::finish(
        &mut c,
        &a.id,
        &RunFinish {
            state: RunState::Succeeded,
            ended_at: 20,
            bytes_new: Some(5),
            bytes_total: Some(10),
            files: Some(2),
            error: None,
            skip_reason: None,
        },
    )
    .await
    .unwrap();
    assert!(runs::interrupted(&mut c).await.unwrap().is_empty());
    assert_eq!(
        runs::get(&mut c, &a.id).await.unwrap().unwrap().state,
        RunState::Succeeded
    );
    assert_eq!(
        runs::get(&mut c, &b.id).await.unwrap().unwrap().state,
        RunState::Queued
    );
}

#[tokio::test]
async fn snapshot_upsert_is_unique_per_destination() {
    let (pool, _d) = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d1 = dest(Provider::Local, "local-default", true);
    let d2 = dest(Provider::S3, "offsite", false);
    destinations::insert(&mut c, &d1).await.unwrap();
    destinations::insert(&mut c, &d2).await.unwrap();

    let mut s = snap(&d1.id, 'a', Some(SELF_PLAN_ID), 100);
    snapshots::upsert_many(&mut c, std::slice::from_ref(&s))
        .await
        .unwrap();
    // Same (destination, restic id) again: updated, not duplicated; id and pin kept.
    sqlx::query("UPDATE backup_snapshots SET pinned = 1")
        .execute(&mut *c)
        .await
        .unwrap();
    let orig_id = s.id.clone();
    s.id = ids::new_id();
    s.bytes_total = Some(99);
    s.plan_id = None;
    snapshots::upsert_many(&mut c, std::slice::from_ref(&s))
        .await
        .unwrap();
    // Same restic id on another destination is a separate row.
    let other = snap(&d2.id, 'a', Some(SELF_PLAN_ID), 100);
    snapshots::upsert_many(&mut c, &[other, snap(&d1.id, 'b', Some(SELF_PLAN_ID), 200)])
        .await
        .unwrap();

    let list = snapshots::list_for_plan(&mut c, SELF_PLAN_ID)
        .await
        .unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].time, 200, "newest first");
    let kept = list.iter().find(|r| r.id == orig_id).unwrap();
    assert_eq!(kept.bytes_total, Some(99));
    assert!(kept.pinned);
    assert_eq!(
        kept.plan_id.as_deref(),
        Some(SELF_PLAN_ID),
        "plan link not erased"
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_snapshots")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(n, 3);
}
