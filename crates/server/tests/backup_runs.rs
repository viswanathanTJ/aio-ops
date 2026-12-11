//! The run executor and the daily self-backup plan (Task 12): the self run
//! end to end over the worker socket, run states, the snapshot cache,
//! retention, events, startup recovery and the 30 s tick.
//!
//! Every test builds its own `RunCtx` over the test's `AppState` (database,
//! worker socket) and a recording `AgentPort` that forwards to a
//! `FakeAgent`. The recorder plays the agent's filesystem part: it creates
//! the self-copy dir on `SelfCopyPrepare` and removes it on
//! `StagingRemove`. Snapshot ids and the repo key are built at run time.

mod common;

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
use aio_ops_backup::agent::{AgentFailure, AgentPort, BoxFuture};
use aio_ops_backup::destinations::repo_key_ref;
use aio_ops_backup::job::JobLimits;
use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::repo::{destinations, plans, runs, snapshots};
use aio_ops_backup::run::{self, RunCtx, Tick};
use aio_ops_backup::schedule::next_daily_utc;
use aio_ops_backup::socket;
use aio_ops_backup::worker_proto::{DestOutcome, KeepSpec, SavedInfo};
use aio_ops_backup::{
    DestState, DestinationRow, Provider, RunState, RunTrigger, SELF_PLAN_ID, SnapshotRow,
};
use aio_ops_db::sqlx::{self, SqlitePool};
use aio_ops_hub::Hub;
use aio_ops_observe_api::{EventSink, Severity};
use aio_ops_proto::backup::{BackupOp, BackupResult, JobPhase, JobState, WorkerStart};
use aio_ops_secrets::{LocalSealedStore, SecretValue};
use aio_ops_server::AppState;
use aio_ops_server::state_ext::backup::AgentAdapter;
use aio_ops_test_support::fake_worker::{FakeWorker, FakeWorkerRun};
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};
use common::FakeClock;
use serde_json::{Value, json};
use time::OffsetDateTime;

// ------------------------------------------------------------ recorder --

/// Forwards every op to the fake agent, records it, and plays the agent's
/// filesystem part for the self-copy dir.
struct Recorder {
    inner: AgentAdapter,
    data_dir: PathBuf,
    ops: Mutex<Vec<BackupOp>>,
    /// `JobStatus` answers that override the fake agent, by job id.
    phases: Mutex<HashMap<String, JobPhase>>,
    /// Whether the self copy existed when `StagingRemove` came.
    copies_seen: AtomicUsize,
    /// When set, `WorkerStart` is refused with this reason.
    refuse_start: Mutex<Option<String>>,
    /// When set, every op fails as if the agent socket were down.
    down: std::sync::atomic::AtomicBool,
    /// When set, `WorkerStart` gets a reply of the wrong kind.
    odd_start: std::sync::atomic::AtomicBool,
    /// When set, this destination is deleted as `WorkerStart` arrives.
    delete_on_start: Mutex<Option<(SqlitePool, String)>>,
    /// How many `StagingRemove` calls still get `job_running` (the real
    /// agent frees a job's slot only on its next watch tick).
    staging_busy: AtomicUsize,
}

impl Recorder {
    fn ops(&self) -> Vec<BackupOp> {
        self.ops.lock().unwrap().clone()
    }

    fn count(&self, f: impl Fn(&BackupOp) -> bool) -> usize {
        self.ops().iter().filter(|o| f(o)).count()
    }

    fn worker_starts(&self) -> Vec<WorkerStart> {
        self.ops()
            .into_iter()
            .filter_map(|o| match o {
                BackupOp::WorkerStart(w) => Some(w),
                _ => None,
            })
            .collect()
    }

    fn staging_removed(&self) -> Vec<String> {
        self.ops()
            .into_iter()
            .filter_map(|o| match o {
                BackupOp::StagingRemove { job_id } => Some(job_id),
                _ => None,
            })
            .collect()
    }
}

impl AgentPort for Recorder {
    fn call(&self, op: BackupOp) -> BoxFuture<'_, Result<BackupResult, AgentFailure>> {
        Box::pin(async move {
            self.ops.lock().unwrap().push(op.clone());
            if self.down.load(Ordering::SeqCst) {
                return Err(AgentFailure::Unavailable("the agent socket is down".into()));
            }
            match &op {
                BackupOp::SelfCopyPrepare { job_id } => {
                    std::fs::create_dir_all(self.data_dir.join("self-copy").join(job_id)).unwrap();
                }
                BackupOp::StagingRemove { job_id } => {
                    if self
                        .staging_busy
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                        .is_ok()
                    {
                        return Err(AgentFailure::Agent(aio_ops_proto::AgentError::Refused(
                            aio_ops_proto::Refusal {
                                reason: "job_running".to_owned(),
                                detail: String::new(),
                            },
                        )));
                    }
                    let dir = self.data_dir.join("self-copy").join(job_id);
                    if dir.join("aio-ops.db").is_file() {
                        self.copies_seen.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = std::fs::remove_dir_all(dir);
                }
                BackupOp::WorkerStart(_) => {
                    let gone = self.delete_on_start.lock().unwrap().take();
                    if let Some((db, id)) = gone {
                        let mut c = db.acquire().await.unwrap();
                        destinations::delete(&mut c, &id).await.unwrap();
                    }
                    if self.odd_start.load(Ordering::SeqCst) {
                        return Ok(BackupResult::Done);
                    }
                    let reason = self.refuse_start.lock().unwrap().clone();
                    if let Some(reason) = reason {
                        return Err(AgentFailure::Agent(aio_ops_proto::AgentError::Refused(
                            aio_ops_proto::Refusal {
                                reason,
                                detail: String::new(),
                            },
                        )));
                    }
                }
                BackupOp::JobStatus { job_id } => {
                    let phase = self.phases.lock().unwrap().get(job_id).copied();
                    if let Some(state) = phase {
                        return Ok(BackupResult::Job(JobState {
                            job_id: job_id.clone(),
                            state,
                            exit_status: None,
                            memory_peak_bytes: None,
                            stderr_tail: String::new(),
                        }));
                    }
                }
                _ => {}
            }
            self.inner.call(op).await
        })
    }
}

// ------------------------------------------------------------- harness --

/// Counts emitted events by kind and keeps their data.
#[derive(Default)]
struct CountingSink {
    events: Mutex<Vec<(String, String, Severity, Value)>>,
}

impl CountingSink {
    fn count(&self, kind: &str) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.0 == kind)
            .count()
    }

    fn data(&self, kind: &str) -> Vec<Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.0 == kind)
            .map(|e| e.3.clone())
            .collect()
    }
}

#[async_trait::async_trait]
impl EventSink for CountingSink {
    async fn emit(&self, kind: &str, subject: &str, severity_hint: Severity, data: Value) {
        self.events.lock().unwrap().push((
            kind.to_owned(),
            subject.to_owned(),
            severity_hint,
            data,
        ));
    }
}

struct T {
    _dir: tempfile::TempDir,
    st: AppState,
    fake: FakeAgentHandle,
    sock: PathBuf,
    clock: Arc<FakeClock>,
    rec: Arc<Recorder>,
    sink: Arc<CountingSink>,
    ctx: RunCtx,
    /// The instance repo key (a known secret for redaction checks).
    repo_key: String,
}

/// Short bounds so a worker that never connects fails fast.
const TEST_LIMITS: JobLimits = JobLimits {
    connect: Duration::from_secs(3),
    overall: Duration::from_secs(30),
    poll: Duration::from_millis(100),
    grace: Duration::from_millis(300),
};

async fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = common::state_with_clock(dir.path(), "https://ops.example.com", clock.clone()).await;
    let fake = FakeAgent::start(&st.config.agent_socket);
    let meta = std::fs::metadata(dir.path()).unwrap();
    let sock = dir.path().join("backup.sock");
    let listener = socket::bind(&sock, meta.gid()).unwrap();
    st.backup.serve_on(listener, meta.uid());

    // A hub of the test's own, so the events can be counted.
    let sink = Arc::new(CountingSink::default());
    let hub = Hub::new();
    hub.set_events(sink.clone()).unwrap();
    hub.seal(Arc::new(LocalSealedStore::new(
        st.key.clone(),
        st.db.clone(),
    )));

    let rec = Arc::new(Recorder {
        inner: AgentAdapter(st.agent.clone()),
        data_dir: dir.path().to_owned(),
        ops: Mutex::new(Vec::new()),
        phases: Mutex::new(HashMap::new()),
        copies_seen: AtomicUsize::new(0),
        refuse_start: Mutex::new(None),
        down: std::sync::atomic::AtomicBool::new(false),
        odd_start: std::sync::atomic::AtomicBool::new(false),
        delete_on_start: Mutex::new(None),
        staging_busy: AtomicUsize::new(0),
    });
    let mut ctx = RunCtx::new(
        st.db.clone(),
        rec.clone(),
        hub.clone(),
        st.backup.nonces.clone(),
        st.backup.jobs.clone(),
        clock.clone(),
        dir.path().to_owned(),
        // The agent's binds use the same (temp) data dir in this harness.
        dir.path().to_owned(),
    );
    ctx.limits = TEST_LIMITS;

    // The instance repo key, as the first destination create makes it.
    let mut c = st.db.acquire().await.unwrap();
    let key = hex(&*NonceRegistry::generate().unwrap());
    hub.secrets()
        .put_system(&mut c, &repo_key_ref(), SecretValue::from_str(&key), "test")
        .await
        .unwrap();
    drop(c);
    let repo_key = key;
    T {
        _dir: dir,
        st,
        fake,
        sock,
        clock,
        rec,
        sink,
        ctx,
        repo_key,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// A random restic snapshot id (64 lower-case hex characters).
fn rid() -> String {
    hex(&*NonceRegistry::generate().unwrap())
}

fn now(t: &T) -> i64 {
    aio_ops_core::Clock::now(&*t.clock).unix_timestamp()
}

/// Adds a local destination to the self plan; the first one is the default.
async fn add_local(db: &SqlitePool, name: &str, label: &str) -> String {
    let mut c = db.acquire().await.unwrap();
    let is_default = destinations::default_local(&mut c).await.unwrap().is_none();
    let id = aio_ops_backup::ids::new_id();
    destinations::insert(
        &mut c,
        &DestinationRow {
            id: id.clone(),
            provider: Provider::Local,
            label: label.to_owned(),
            account_hint: None,
            config: json!({"root_id": 0, "name": name}).to_string(),
            secret_fields: "[]".to_owned(),
            is_default_local: is_default,
            auth_state: "ok".to_owned(),
            auth_error: None,
            created_by: "test".to_owned(),
            created_at: 1,
        },
    )
    .await
    .unwrap();
    plans::add_destination(&mut c, SELF_PLAN_ID, &id, true)
        .await
        .unwrap();
    id
}

fn saved(forgotten: Vec<String>) -> (String, DestOutcome) {
    let id = rid();
    (
        id.clone(),
        DestOutcome::Saved {
            restic_id: id,
            bytes_new: 10,
            bytes_total: 100,
            files: 3,
            error_count: 0,
            time: 1_800_000_000,
            forgotten,
        },
    )
}

fn failed(error: &str, auth_expired: bool) -> DestOutcome {
    DestOutcome::Failed {
        auth_expired,
        error: error.to_owned(),
        saved: None,
    }
}

async fn queue(t: &T, trigger: RunTrigger) -> String {
    let mut c = t.st.db.acquire().await.unwrap();
    runs::insert_queued(&mut c, SELF_PLAN_ID, trigger, Some("test"), now(t))
        .await
        .unwrap()
        .id
}

/// Runs `run_id` while a fake worker answers with `script`.
async fn execute_with(t: &T, run_id: &str, script: Vec<DestOutcome>) -> (RunState, FakeWorkerRun) {
    let sock = t.sock.clone();
    let w = tokio::spawn(async move { FakeWorker::for_socket(&sock, script).await });
    let state = run::execute(&t.ctx, run_id).await;
    let worker = w.await.unwrap().expect("the fake worker got the job");
    (state, worker)
}

async fn get_run(t: &T, id: &str) -> aio_ops_backup::RunRow {
    let mut c = t.st.db.acquire().await.unwrap();
    runs::get(&mut c, id).await.unwrap().unwrap()
}

async fn run_dests(t: &T, id: &str) -> HashMap<String, aio_ops_backup::RunDestinationRow> {
    let mut c = t.st.db.acquire().await.unwrap();
    runs::destinations_of_run(&mut c, id)
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.destination_id.clone(), r))
        .collect()
}

async fn snaps(t: &T) -> Vec<SnapshotRow> {
    sqlx::query_as::<_, SnapshotRow>(
        "SELECT id, destination_id, restic_id, plan_id, run_id, time, paths, tags, bytes_total, \
         bytes_new, files, error_count, pinned, keep_until, forgotten_at FROM backup_snapshots",
    )
    .fetch_all(&t.st.db)
    .await
    .unwrap()
}

async fn audit_rows(db: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(db)
        .await
        .unwrap()
}

fn self_copy_db(dir: &Path, job: &str) -> PathBuf {
    dir.join("self-copy").join(job).join("aio-ops.db")
}

// --------------------------------------------------------------- tests --

#[tokio::test]
async fn self_run_succeeds_and_caches_snapshots() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    let extra = add_local(&t.st.db, "extra", "Second disk").await;
    t.fake
        .scenario("backup", "job_running_then_succeeded")
        .unwrap();
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (a, b) = (saved(vec![]), saved(vec![]));
    let (state, worker) = execute_with(&t, &run_id, vec![a.1, b.1]).await;
    assert_eq!(state, RunState::Succeeded);

    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Succeeded);
    assert!(run.ended_at.is_some());
    assert_eq!(run.error, None);
    let job = run.agent_job_id.clone().expect("the agent job is recorded");

    // One job id everywhere: SelfCopyPrepare, SelfData, the spec, StagingRemove.
    let spec = &worker.spec;
    assert_eq!(spec.job_id, job);
    assert_eq!(
        t.rec
            .count(|o| matches!(o, BackupOp::SelfCopyPrepare { job_id } if *job_id == job)),
        1
    );
    let starts = t.rec.worker_starts();
    assert_eq!(starts.len(), 1);
    assert_eq!(
        starts[0].sources,
        vec![aio_ops_proto::backup::Source::SelfData {
            job_id: job.clone()
        }]
    );
    assert_eq!(
        starts[0]
            .local_repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["aio-ops", "extra"]
    );
    assert_eq!(t.rec.staging_removed(), vec![job.clone()]);
    // The copy was made with VACUUM INTO before the worker started, and removed.
    assert_eq!(t.rec.copies_seen.load(Ordering::SeqCst), 1);
    assert!(!self_copy_db(t.ctx.data_dir.as_path(), &job).exists());

    // The spec: local first, the self-copy and config as sources, no deny
    // list (it holds /var/lib/aio-ops), the group tags.
    let ids: Vec<&str> = spec
        .destinations
        .iter()
        .map(|d| d.dest_id.as_str())
        .collect();
    assert_eq!(ids, [local.as_str(), extra.as_str()]);
    assert_eq!(
        spec.sources,
        vec![
            self_copy_db(t.ctx.data_dir.as_path(), &job),
            PathBuf::from("/etc/aio-ops/config.toml"),
        ]
    );
    assert!(spec.deny.is_empty());
    for tag in [
        format!("plan:{SELF_PLAN_ID}"),
        format!("run:{run_id}"),
        "aio-ops".to_owned(),
    ] {
        assert!(spec.tags.contains(&tag), "{tag} in {:?}", spec.tags);
    }

    let d = run_dests(&t, &run_id).await;
    assert_eq!(d[&local].state, DestState::Ok);
    assert_eq!(d[&local].snapshot_id.as_deref(), Some(a.0.as_str()));
    assert_eq!(d[&extra].snapshot_id.as_deref(), Some(b.0.as_str()));

    let s = snaps(&t).await;
    assert_eq!(s.len(), 2);
    for row in &s {
        assert_eq!(row.plan_id.as_deref(), Some(SELF_PLAN_ID));
        assert_eq!(row.run_id.as_deref(), Some(run_id.as_str()));
        assert_eq!(row.bytes_total, Some(100));
        assert!(row.forgotten_at.is_none());
    }
    assert_eq!(t.sink.count("backup.failed"), 0);
    assert_eq!(t.sink.count("backup.partial"), 0);
}

#[tokio::test]
async fn partial_when_one_of_two_fails() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    let extra = add_local(&t.st.db, "extra", "Second disk").await;
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (state, _) = execute_with(
        &t,
        &run_id,
        vec![saved(vec![]).1, failed("disk full", false)],
    )
    .await;
    assert_eq!(state, RunState::Partial);
    let d = run_dests(&t, &run_id).await;
    assert_eq!(d[&local].state, DestState::Ok);
    assert_eq!(d[&extra].state, DestState::Failed);
    assert!(d[&extra].error.as_deref().unwrap().contains("disk full"));
    assert_eq!(get_run(&t, &run_id).await.state, RunState::Partial);
    assert_eq!(t.sink.count("backup.partial"), 1);
    assert_eq!(t.sink.count("backup.failed"), 0);
    let data = &t.sink.data("backup.partial")[0];
    assert_eq!(data["plan"], "aio-ops-self");
    assert_eq!(data["run_id"], run_id.as_str());
    assert_eq!(data["destinations"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn forget_only_after_success() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    // Two cached snapshots the worker will report as forgotten.
    let (old1, old2) = (rid(), rid());
    {
        let mut c = t.st.db.acquire().await.unwrap();
        let row = |restic_id: &str| SnapshotRow {
            id: aio_ops_backup::ids::new_id(),
            destination_id: local.clone(),
            restic_id: restic_id.to_owned(),
            plan_id: Some(SELF_PLAN_ID.to_owned()),
            run_id: None,
            time: 1,
            paths: "[]".to_owned(),
            tags: "[]".to_owned(),
            bytes_total: None,
            bytes_new: None,
            files: None,
            error_count: 0,
            pinned: false,
            keep_until: None,
            forgotten_at: None,
        };
        snapshots::upsert_many(&mut c, &[row(&old1), row(&old2)])
            .await
            .unwrap();
    }

    // A saved snapshot whose forget then failed: cached, the destination
    // failed, nothing forgotten.
    let r1 = queue(&t, RunTrigger::Manual).await;
    let kept = rid();
    let saved_then_failed = DestOutcome::Failed {
        auth_expired: false,
        error: format!("snapshot {kept} saved, but forget failed: lock"),
        saved: Some(SavedInfo {
            restic_id: kept.clone(),
            bytes_new: 1,
            bytes_total: 2,
            files: 1,
            error_count: 0,
            time: 1_800_000_000,
        }),
    };
    let (state, worker) = execute_with(&t, &r1, vec![saved_then_failed]).await;
    assert_eq!(state, RunState::Failed);
    // The self plan's retention travels with the job.
    assert_eq!(
        worker.spec.keep,
        Some(KeepSpec {
            last: 0,
            daily: 7,
            weekly: 4,
            monthly: 6,
            within_days: None
        })
    );
    let d = run_dests(&t, &r1).await;
    assert_eq!(d[&local].state, DestState::Failed);
    assert_eq!(d[&local].snapshot_id.as_deref(), Some(kept.as_str()));
    let s = snaps(&t).await;
    assert!(
        s.iter()
            .any(|r| r.restic_id == kept && r.forgotten_at.is_none())
    );
    assert!(s.iter().all(|r| r.forgotten_at.is_none()));

    // A saved snapshot: its forgotten list is applied.
    let r2 = queue(&t, RunTrigger::Manual).await;
    let (state, _) = execute_with(&t, &r2, vec![saved(vec![old1.clone()]).1]).await;
    assert_eq!(state, RunState::Succeeded);
    let s = snaps(&t).await;
    let by = |id: &str| s.iter().find(|r| r.restic_id == id).unwrap().clone();
    assert_eq!(by(&old1).forgotten_at, Some(now(&t)));
    assert_eq!(by(&old2).forgotten_at, None);
    assert_eq!(by(&kept).forgotten_at, None);
}

#[tokio::test]
async fn all_unchanged_is_skipped_no_changes() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    add_local(&t.st.db, "extra", "Second disk").await;
    let run_id = queue(&t, RunTrigger::Schedule).await;
    let (state, _) = execute_with(
        &t,
        &run_id,
        vec![DestOutcome::Unchanged, DestOutcome::Unchanged],
    )
    .await;
    assert_eq!(state, RunState::Skipped);
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Skipped);
    assert_eq!(run.skip_reason.as_deref(), Some("no changes"));
    assert!(snaps(&t).await.is_empty());
    assert!(
        run_dests(&t, &run_id)
            .await
            .values()
            .all(|d| d.state == DestState::Skipped)
    );
}

#[tokio::test]
async fn self_copy_removed_on_failure() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    // The unit fails and no worker ever connects.
    t.fake.scenario("backup", "worker_fails").unwrap();
    let run_id = queue(&t, RunTrigger::Manual).await;
    let state = run::execute(&t.ctx, &run_id).await;
    assert_eq!(state, RunState::Failed);
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Failed);
    assert!(run.error.is_some());
    let job = run.agent_job_id.unwrap();
    assert_eq!(t.rec.staging_removed(), vec![job.clone()]);
    assert_eq!(t.rec.copies_seen.load(Ordering::SeqCst), 1);
    assert!(!self_copy_db(t.ctx.data_dir.as_path(), &job).exists());
    // No destination is left pending.
    assert_eq!(
        run_dests(&t, &run_id).await[&local].state,
        DestState::Failed
    );
    assert_eq!(t.sink.count("backup.failed"), 1);

    // The agent refuses the start after the copy was made.
    *t.rec.refuse_start.lock().unwrap() = Some("systemd_unavailable".to_owned());
    let r2 = queue(&t, RunTrigger::Manual).await;
    assert_eq!(run::execute(&t.ctx, &r2).await, RunState::Failed);
    let run = get_run(&t, &r2).await;
    assert!(
        run.error
            .as_deref()
            .unwrap()
            .contains("systemd_unavailable")
    );
    let job = run.agent_job_id.unwrap();
    assert!(t.rec.staging_removed().contains(&job));
    assert_eq!(t.rec.copies_seen.load(Ordering::SeqCst), 2);
    assert!(!self_copy_db(t.ctx.data_dir.as_path(), &job).exists());
    assert_eq!(run_dests(&t, &r2).await[&local].state, DestState::Failed);
}

/// The worker's `Done` can reach the server before the agent's watch tick
/// has freed the job, so the agent answers `StagingRemove` with
/// `job_running` for a moment (seen in the container test): the self copy
/// must still go.
#[tokio::test]
async fn self_copy_removed_once_the_agent_frees_the_job() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    t.rec.staging_busy.store(2, Ordering::SeqCst);
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (state, _worker) = execute_with(&t, &run_id, vec![saved(vec![]).1]).await;
    assert_eq!(state, RunState::Succeeded);
    let job = get_run(&t, &run_id).await.agent_job_id.unwrap();
    assert_eq!(
        t.rec.staging_removed(),
        vec![job.clone(), job.clone(), job.clone()]
    );
    assert_eq!(t.rec.copies_seen.load(Ordering::SeqCst), 1);
    assert!(!self_copy_db(t.ctx.data_dir.as_path(), &job).exists());
}

#[tokio::test]
async fn audit_head_tags_present() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    for n in 0..2 {
        t.st.audit
            .append(AuditEntry {
                actor_kind: ActorKind::System,
                actor_id: None,
                ip: None,
                user_agent: None,
                action: format!("test.row.{n}"),
                target: None,
                summary: json!({ "n": n }),
                result: AuditResult::Ok,
            })
            .await
            .unwrap();
    }
    let (seq, hash): (i64, Vec<u8>) =
        sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_one(&t.st.db)
            .await
            .unwrap();
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (_, worker) = execute_with(&t, &run_id, vec![saved(vec![]).1]).await;
    let tags = &worker.spec.tags;
    assert!(tags.contains(&format!("audit-seq:{seq}")), "{tags:?}");
    assert!(
        tags.contains(&format!("audit-head:{}", hex(&hash))),
        "{tags:?}"
    );
    // The cached snapshot carries them too.
    let s = snaps(&t).await;
    assert!(s[0].tags.contains(&format!("audit-seq:{seq}")));
}

#[tokio::test]
async fn local_key_excluded_by_default() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let r1 = queue(&t, RunTrigger::Manual).await;
    let (_, worker) = execute_with(&t, &r1, vec![saved(vec![]).1]).await;
    let starts = t.rec.worker_starts();
    assert!(!starts[0].include_local_key);
    assert!(!worker.spec.sources.iter().any(|p| p.ends_with("local.key")));

    // The owner's opt-in (setting backup.self_include_local_key).
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('backup.self_include_local_key', 'true')",
    )
    .execute(&t.st.db)
    .await
    .unwrap();
    let r2 = queue(&t, RunTrigger::Manual).await;
    let (_, worker) = execute_with(&t, &r2, vec![saved(vec![]).1]).await;
    let starts = t.rec.worker_starts();
    assert!(starts[1].include_local_key);
    assert!(
        worker
            .spec
            .sources
            .contains(&t.ctx.data_dir.join("local.key"))
    );
}

#[tokio::test]
async fn no_destination_skips_and_warns_once() {
    let t = setup().await;
    // Two nightly runs with no destination: skipped, no agent call, one
    // Warning (on entering the state), no backup.failed.
    for _ in 0..2 {
        let run_id = queue(&t, RunTrigger::Schedule).await;
        assert_eq!(run::execute(&t.ctx, &run_id).await, RunState::Skipped);
        let run = get_run(&t, &run_id).await;
        assert_eq!(run.skip_reason.as_deref(), Some("no_destination"));
        assert_eq!(run.error, None);
        assert_eq!(run.agent_job_id, None);
    }
    assert!(t.rec.ops().is_empty(), "{:?}", t.rec.ops());
    assert_eq!(t.fake.requests("Backup.WorkerStart"), 0);
    assert_eq!(t.fake.requests("Backup.BackupRoots"), 0);
    assert_eq!(t.sink.count("backup.no_destination"), 1);
    assert_eq!(t.sink.count("backup.failed"), 0);
    let ev = t.sink.events.lock().unwrap().clone();
    let ev = ev.iter().find(|e| e.0 == "backup.no_destination").unwrap();
    assert_eq!(ev.2, Severity::Warning);
    assert_eq!(ev.1, "aio-ops-self");

    // A destination is added, a run works, then the destination goes: one
    // more Warning.
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    let r = queue(&t, RunTrigger::Schedule).await;
    let (state, _) = execute_with(&t, &r, vec![saved(vec![]).1]).await;
    assert_eq!(state, RunState::Succeeded);
    let mut c = t.st.db.acquire().await.unwrap();
    plans::add_destination(&mut c, SELF_PLAN_ID, &local, false)
        .await
        .unwrap();
    drop(c);
    let r = queue(&t, RunTrigger::Schedule).await;
    assert_eq!(run::execute(&t.ctx, &r).await, RunState::Skipped);
    assert_eq!(t.sink.count("backup.no_destination"), 2);
}

#[tokio::test]
async fn unsupported_data_dir_fails_without_agent_call() {
    let mut t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    t.ctx.agent_data_dir = PathBuf::from("/var/lib/aio-ops");
    assert!(!t.ctx.data_dir_supported());
    let run_id = queue(&t, RunTrigger::Manual).await;
    assert_eq!(run::execute(&t.ctx, &run_id).await, RunState::Failed);
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.error.as_deref(), Some("data_dir_unsupported"));
    assert!(t.rec.ops().is_empty());
}

#[tokio::test]
async fn agent_unavailable_keeps_the_overdue_run() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let due = now(&t) - 3_600;
    let mut c = t.st.db.acquire().await.unwrap();
    plans::set_next_run_at(&mut c, SELF_PLAN_ID, Some(due))
        .await
        .unwrap();
    drop(c);
    let next_run_at = || async {
        let mut c = t.st.db.acquire().await.unwrap();
        plans::next_run_at(&mut c, SELF_PLAN_ID)
            .await
            .unwrap()
            .unwrap()
    };
    let schedule_runs = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM backup_runs WHERE \"trigger\" = 'schedule'",
        )
        .fetch_one(&t.st.db)
        .await
        .unwrap()
    };

    // Boot: the agent socket is not up yet.
    t.rec.down.store(true, Ordering::SeqCst);
    assert_eq!(run::tick(&t.ctx).await, Tick::Unavailable);
    let mut c = t.st.db.acquire().await.unwrap();
    let queued = runs::claim_next_queued(&mut c, now(&t)).await.unwrap();
    drop(c);
    // (Claiming here is only a probe: put it back.)
    let queued = queued.expect("the run stays queued");
    let mut c = t.st.db.acquire().await.unwrap();
    runs::requeue(&mut c, &queued.id).await.unwrap();
    drop(c);
    assert_eq!(next_run_at().await, due, "next_run_at waits for a real run");
    assert_eq!(t.sink.count("backup.failed"), 0);

    // Inside the back-off: no new run, no agent call.
    let calls = t.rec.ops().len();
    assert_eq!(run::tick(&t.ctx).await, Tick::Idle);
    assert_eq!(t.rec.ops().len(), calls);
    assert_eq!(schedule_runs().await, 1);

    // The agent is up: exactly one run executes, and only now does the
    // schedule move on.
    t.clock.advance(300);
    t.rec.down.store(false, Ordering::SeqCst);
    let sock = t.sock.clone();
    let w = tokio::spawn(async move { FakeWorker::for_socket(&sock, vec![saved(vec![]).1]).await });
    let ticked = run::tick(&t.ctx).await;
    w.await.unwrap().unwrap();
    assert_eq!(ticked, Tick::Ran(queued.id.clone(), RunState::Succeeded));
    assert_eq!(schedule_runs().await, 1);
    assert_eq!(t.rec.worker_starts().len(), 1);
    assert!(next_run_at().await > now(&t));
    assert_eq!(run::tick(&t.ctx).await, Tick::Idle);
    assert_eq!(schedule_runs().await, 1);
}

#[tokio::test]
async fn worker_socket_not_served_keeps_the_run_queued() {
    let mut t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ctx = std::mem::replace(
        &mut t.ctx,
        RunCtx::new(
            t.st.db.clone(),
            t.rec.clone(),
            Hub::new(),
            t.st.backup.nonces.clone(),
            t.st.backup.jobs.clone(),
            t.clock.clone(),
            PathBuf::new(),
            PathBuf::new(),
        ),
    );
    let mut ctx = ctx.with_worker_flag(flag.clone());
    ctx.limits = TEST_LIMITS;
    let run_id = queue(&t, RunTrigger::Manual).await;
    assert_eq!(run::tick(&ctx).await, Tick::Unavailable);
    assert_eq!(get_run(&t, &run_id).await.state, RunState::Queued);
    assert!(t.rec.ops().is_empty());
}

#[tokio::test]
async fn secrets_in_worker_errors_never_reach_runs_or_events() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    let extra = add_local(&t.st.db, "extra", "Second disk").await;
    let key = t.repo_key.clone();
    let leak = format!(
        "upload failed: key={key} at https://ops:{key}@s3.example.com/b?X-Amz-Signature={key}"
    );
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (state, _) =
        execute_with(&t, &run_id, vec![failed(&leak, false), failed(&leak, true)]).await;
    assert_eq!(state, RunState::Failed);
    let run = get_run(&t, &run_id).await;
    let d = run_dests(&t, &run_id).await;
    let mut c = t.st.db.acquire().await.unwrap();
    let auth_error = destinations::get(&mut c, &extra)
        .await
        .unwrap()
        .unwrap()
        .auth_error
        .unwrap_or_default();
    drop(c);
    let events = format!("{:?}", t.sink.events.lock().unwrap());
    for (what, text) in [
        ("run error", run.error.clone().unwrap()),
        ("local error", d[&local].error.clone().unwrap()),
        ("extra error", d[&extra].error.clone().unwrap()),
        ("auth_error", auth_error),
        ("events", events),
    ] {
        assert!(
            !text.contains(&key),
            "the repo key leaked into {what}: {text}"
        );
    }
    assert!(run.error.unwrap().contains("s3.example.com"));
}

#[tokio::test]
async fn a_crash_mid_run_keeps_the_reported_results() {
    let t = setup().await;
    let a = add_local(&t.st.db, "aio-ops", "local-default").await;
    let b = add_local(&t.st.db, "extra", "Second disk").await;
    let run_id = queue(&t, RunTrigger::Schedule).await;
    let (saved_a, outcome_a) = saved(vec![]);
    // The worker reports A, then stays connected while B "runs".
    let worker = tokio::spawn(manual_worker(
        t.st.db.clone(),
        t.sock.clone(),
        run_id.clone(),
        vec![outcome_a],
        Some(Duration::from_secs(30)),
    ));
    // The server "crashes" once A's result is in the database.
    tokio::select! {
        _ = run::execute(&t.ctx, &run_id) => panic!("the run should still be going"),
        () = async {
            loop {
                if run_dests(&t, &run_id).await.get(&a).is_some_and(|r| r.state == DestState::Ok) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } => {}
    }
    worker.abort();
    assert_eq!(get_run(&t, &run_id).await.state, RunState::Running);
    assert!(snaps(&t).await.iter().any(|s| s.restic_id == saved_a));

    // After the restart.
    let job = get_run(&t, &run_id).await.agent_job_id.unwrap();
    t.rec.phases.lock().unwrap().insert(job, JobPhase::Unknown);
    assert_eq!(run::recover(&t.ctx).await, 1);
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(run.error.as_deref(), Some("interrupted"));
    let d = run_dests(&t, &run_id).await;
    assert_eq!(d[&a].state, DestState::Ok);
    assert_eq!(d[&a].snapshot_id.as_deref(), Some(saved_a.as_str()));
    assert_eq!(d[&b].state, DestState::Failed);
    assert_eq!(d[&b].error.as_deref(), Some("interrupted"));
    let s = snaps(&t).await;
    let row = s.iter().find(|s| s.restic_id == saved_a).unwrap();
    assert_eq!(row.run_id.as_deref(), Some(run_id.as_str()));
    assert!(row.tags.contains(&format!("run:{run_id}")));
}

#[tokio::test]
async fn startup_fails_interrupted_runs() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    // Four runs left `running` by a crash: the agent knows nothing of one,
    // one failed, one is still running, and one never got a job.
    let mut ids = Vec::new();
    for phase in [
        Some(JobPhase::Unknown),
        Some(JobPhase::Failed),
        Some(JobPhase::Running),
        None,
    ] {
        let run_id = queue(&t, RunTrigger::Schedule).await;
        let mut c = t.st.db.acquire().await.unwrap();
        runs::claim_next_queued(&mut c, now(&t))
            .await
            .unwrap()
            .unwrap();
        let job = aio_ops_backup::ids::new_id();
        if let Some(p) = phase {
            runs::set_running(&mut c, &run_id, &job).await.unwrap();
            t.rec.phases.lock().unwrap().insert(job.clone(), p);
        }
        ids.push((run_id, phase.map(|_| job)));
    }
    // A queued run is not touched.
    let waiting = queue(&t, RunTrigger::Manual).await;

    let n = run::recover(&t.ctx).await;
    assert_eq!(n, 4);
    for (run_id, job) in &ids {
        let run = get_run(&t, run_id).await;
        assert_eq!(run.state, RunState::Failed, "{run_id}");
        assert_eq!(run.error.as_deref(), Some("interrupted"));
        assert!(run.ended_at.is_some());
        if let Some(job) = job {
            assert!(t.rec.staging_removed().contains(job));
            assert_eq!(
                t.rec
                    .count(|o| matches!(o, BackupOp::JobStatus { job_id } if job_id == job)),
                1
            );
        }
    }
    // The still-running unit is stopped.
    let running_job = ids[2].1.clone().unwrap();
    assert_eq!(
        t.rec
            .count(|o| matches!(o, BackupOp::JobCancel { job_id } if *job_id == running_job)),
        1
    );
    assert_eq!(get_run(&t, &waiting).await.state, RunState::Queued);
    // Each interrupted run is reported as a failed backup.
    assert_eq!(t.sink.count("backup.failed"), 4);
}

#[tokio::test]
async fn auth_expired_sets_state_and_emits_once() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    for _ in 0..2 {
        let run_id = queue(&t, RunTrigger::Schedule).await;
        let (state, _) =
            execute_with(&t, &run_id, vec![failed("HTTP 401 Unauthorized", true)]).await;
        assert_eq!(state, RunState::Failed);
        let d = run_dests(&t, &run_id).await;
        assert!(
            d[&local]
                .error
                .as_deref()
                .unwrap()
                .contains("needs you to sign in again")
        );
    }
    let mut c = t.st.db.acquire().await.unwrap();
    let row = destinations::get(&mut c, &local).await.unwrap().unwrap();
    drop(c);
    assert_eq!(row.auth_state, "expired");
    assert_eq!(t.sink.count("backup.destination_auth_expired"), 1);
    assert_eq!(t.sink.count("backup.failed"), 2);

    // A success clears it; the next expiry emits again.
    let r = queue(&t, RunTrigger::Schedule).await;
    execute_with(&t, &r, vec![saved(vec![]).1]).await;
    let mut c = t.st.db.acquire().await.unwrap();
    assert_eq!(
        destinations::get(&mut c, &local)
            .await
            .unwrap()
            .unwrap()
            .auth_state,
        "ok"
    );
    drop(c);
    let r = queue(&t, RunTrigger::Schedule).await;
    execute_with(&t, &r, vec![failed("HTTP 401", true)]).await;
    assert_eq!(t.sink.count("backup.destination_auth_expired"), 2);
}

#[tokio::test]
async fn tick_runs_overdue_once() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let now0 = now(&t);

    // First start: the next 02:15 UTC is set, nothing runs.
    assert_eq!(run::tick(&t.ctx).await, Tick::Idle);
    let mut c = t.st.db.acquire().await.unwrap();
    let next = plans::next_run_at(&mut c, SELF_PLAN_ID)
        .await
        .unwrap()
        .unwrap();
    drop(c);
    let expect = next_daily_utc(OffsetDateTime::from_unix_timestamp(now0).unwrap(), 2, 15);
    assert_eq!(next, expect.unix_timestamp());
    assert!(next > now0);

    // Three days of downtime: one run, not three.
    t.clock.advance(3 * 86_400);
    let sock = t.sock.clone();
    let w = tokio::spawn(async move { FakeWorker::for_socket(&sock, vec![]).await });
    let ticked = run::tick(&t.ctx).await;
    w.await.unwrap().unwrap();
    let Tick::Ran(run_id, RunState::Skipped) = ticked else {
        panic!("expected a run, got {ticked:?}");
    };
    assert_eq!(get_run(&t, &run_id).await.trigger, RunTrigger::Schedule);
    let mut c = t.st.db.acquire().await.unwrap();
    let next = plans::next_run_at(&mut c, SELF_PLAN_ID)
        .await
        .unwrap()
        .unwrap();
    drop(c);
    assert!(next > now(&t));
    assert!(next - now(&t) <= 86_400);

    assert_eq!(run::tick(&t.ctx).await, Tick::Idle);
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM backup_runs WHERE \"trigger\" = 'schedule'")
            .fetch_one(&t.st.db)
            .await
            .unwrap();
    assert_eq!(n, 1);
    assert_eq!(t.rec.worker_starts().len(), 1);
}

#[tokio::test]
async fn queued_twice_is_skipped_already_running() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let first = run::enqueue(
        &t.st.db,
        SELF_PLAN_ID,
        RunTrigger::Manual,
        Some("u1"),
        now(&t),
    )
    .await
    .unwrap();
    assert_eq!(first.state, RunState::Queued);
    let second = run::enqueue(&t.st.db, SELF_PLAN_ID, RunTrigger::Cli, None, now(&t))
        .await
        .unwrap();
    assert_eq!(second.state, RunState::Skipped);
    assert_eq!(second.skip_reason.as_deref(), Some("already running"));

    // A due schedule while the plan is queued is not queued either.
    let mut c = t.st.db.acquire().await.unwrap();
    plans::set_next_run_at(&mut c, SELF_PLAN_ID, Some(now(&t) - 60))
        .await
        .unwrap();
    // Running too.
    runs::claim_next_queued(&mut c, now(&t))
        .await
        .unwrap()
        .unwrap();
    drop(c);
    let third = run::enqueue(&t.st.db, SELF_PLAN_ID, RunTrigger::Schedule, None, now(&t))
        .await
        .unwrap();
    assert_eq!(third.state, RunState::Skipped);
    let queued: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM backup_runs WHERE state IN ('queued', 'running')")
            .fetch_one(&t.st.db)
            .await
            .unwrap();
    assert_eq!(queued, 1);
}

#[tokio::test]
async fn scheduled_run_writes_no_audit_row() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let before = audit_rows(&t.st.db).await;
    let mut c = t.st.db.acquire().await.unwrap();
    plans::set_next_run_at(&mut c, SELF_PLAN_ID, Some(now(&t) - 1))
        .await
        .unwrap();
    drop(c);
    let sock = t.sock.clone();
    let w = tokio::spawn(async move { FakeWorker::for_socket(&sock, vec![saved(vec![]).1]).await });
    let ticked = run::tick(&t.ctx).await;
    w.await.unwrap().unwrap();
    assert!(
        matches!(ticked, Tick::Ran(_, RunState::Succeeded)),
        "{ticked:?}"
    );
    assert_eq!(audit_rows(&t.st.db).await, before);
}

#[tokio::test]
async fn busy_agent_keeps_the_run_queued_and_backs_off() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    t.fake.scenario("backup", "busy").unwrap();
    let run_id = queue(&t, RunTrigger::Manual).await;
    assert_eq!(run::tick(&t.ctx).await, Tick::Busy);
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Queued);
    assert_eq!(run.started_at, None);
    assert_eq!(t.rec.worker_starts().len(), 1);
    // The prepared copy is removed.
    assert_eq!(t.rec.staging_removed().len(), 1);

    // Inside the back-off nothing is started again.
    assert_eq!(run::tick(&t.ctx).await, Tick::Idle);
    assert_eq!(t.rec.worker_starts().len(), 1);

    // After it, the run is tried again.
    t.clock.advance(600);
    t.fake.scenario("backup", "ok").unwrap();
    let sock = t.sock.clone();
    let w = tokio::spawn(async move { FakeWorker::for_socket(&sock, vec![saved(vec![]).1]).await });
    let ticked = run::tick(&t.ctx).await;
    w.await.unwrap().unwrap();
    assert_eq!(ticked, Tick::Ran(run_id, RunState::Succeeded));
    assert_eq!(t.rec.worker_starts().len(), 2);
}

/// A hand-driven worker for `run_id`: presents the nonce, takes the spec,
/// reports `outcomes` for the first destinations in order, then either
/// holds the stream open for `hold` or drops it at once. Never sends `Done`.
async fn manual_worker(
    db: SqlitePool,
    sock: PathBuf,
    run_id: String,
    outcomes: Vec<DestOutcome>,
    hold: Option<Duration>,
) {
    use aio_ops_backup::worker_proto::{ServerMsg, WorkerMsg, read_frame, write_frame};
    use aio_ops_proto::secret::SecretBytes;

    // The job id is the run's agent job, recorded before the start.
    let job = loop {
        let j: Option<String> =
            sqlx::query_scalar("SELECT agent_job_id FROM backup_runs WHERE id = ?")
                .bind(&run_id)
                .fetch_one(&db)
                .await
                .unwrap();
        if let Some(j) = j {
            break j;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let nonce = aio_ops_test_support::fake_worker::wait_nonce(&job, Duration::from_secs(10))
        .await
        .unwrap();
    let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let hello = WorkerMsg::Hello {
        nonce: SecretBytes::from(nonce.expose()),
    };
    write_frame(&mut s, &hello).await.unwrap();
    let Some(ServerMsg::Job(spec)) = read_frame::<_, ServerMsg>(&mut s).await.unwrap() else {
        panic!("no job spec");
    };
    for (d, outcome) in spec.destinations.iter().zip(outcomes) {
        let result = WorkerMsg::DestResult {
            dest_id: d.dest_id.clone(),
            outcome,
        };
        write_frame(&mut s, &result).await.unwrap();
    }
    if let Some(h) = hold {
        tokio::time::sleep(h).await;
    }
}

#[tokio::test]
async fn worker_exit_without_done_fails_the_run_but_caches_the_snapshot() {
    let t = setup().await;
    let local = add_local(&t.st.db, "aio-ops", "local-default").await;
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (restic, outcome) = saved(vec![]);
    let worker = tokio::spawn(manual_worker(
        t.st.db.clone(),
        t.sock.clone(),
        run_id.clone(),
        vec![outcome],
        None,
    ));
    let state = run::execute(&t.ctx, &run_id).await;
    worker.await.unwrap();
    assert_eq!(state, RunState::Failed);
    let d = run_dests(&t, &run_id).await;
    assert_eq!(d[&local].state, DestState::Ok);
    assert!(snaps(&t).await.iter().any(|s| s.restic_id == restic));
    assert_eq!(t.sink.count("backup.failed"), 1);
}

/// Leaves a `running` run with an agent job, as a crash would.
async fn interrupted_run(t: &T) -> (String, String) {
    let run_id = queue(t, RunTrigger::Schedule).await;
    let mut c = t.st.db.acquire().await.unwrap();
    runs::claim_next_queued(&mut c, now(t))
        .await
        .unwrap()
        .unwrap();
    let job = aio_ops_backup::ids::new_id();
    runs::set_running(&mut c, &run_id, &job).await.unwrap();
    (run_id, job)
}

/// I3: when the agent cannot say whether an interrupted run's worker still
/// runs, recovery keeps the run `running`, leaves its self copy alone and
/// starts no other worker; it tries again on the next tick.
#[tokio::test]
async fn recover_waits_for_a_definitive_job_status() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let (run_id, job) = interrupted_run(&t).await;

    t.rec.down.store(true, Ordering::SeqCst);
    assert_eq!(run::recover(&t.ctx).await, 0);
    assert_eq!(get_run(&t, &run_id).await.state, RunState::Running);
    assert!(t.rec.staging_removed().is_empty());
    assert_eq!(t.rec.count(|o| matches!(o, BackupOp::JobCancel { .. })), 0);

    // A queued run is not started while that one is unresolved.
    let waiting = queue(&t, RunTrigger::Manual).await;
    assert_eq!(run::tick(&t.ctx).await, Tick::Unavailable);
    assert!(t.rec.worker_starts().is_empty());
    assert_eq!(get_run(&t, &waiting).await.state, RunState::Queued);
    assert_eq!(get_run(&t, &run_id).await.state, RunState::Running);

    // The agent answers: the next tick recovers the run, then runs the
    // queued one.
    t.rec.down.store(false, Ordering::SeqCst);
    t.rec
        .phases
        .lock()
        .unwrap()
        .insert(job.clone(), JobPhase::Unknown);
    t.clock.advance(300);
    let sock = t.sock.clone();
    let w = tokio::spawn(async move { FakeWorker::for_socket(&sock, vec![saved(vec![]).1]).await });
    let ticked = run::tick(&t.ctx).await;
    w.await.unwrap().unwrap();
    assert_eq!(ticked, Tick::Ran(waiting.clone(), RunState::Succeeded));
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(run.error.as_deref(), Some("interrupted"));
    assert!(t.rec.staging_removed().contains(&job));
}

/// I3: the wait is bounded. Once the unit's runtime cap (the run limits'
/// overall bound) has passed since the run started, no worker can still
/// run, so recovery fails the run even if the agent cannot answer.
#[tokio::test]
async fn recover_gives_up_waiting_after_the_runtime_cap() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let (run_id, _) = interrupted_run(&t).await;
    t.rec.down.store(true, Ordering::SeqCst);
    assert_eq!(run::recover(&t.ctx).await, 0);
    t.clock
        .advance(i64::try_from(TEST_LIMITS.overall.as_secs()).unwrap() + 1);
    assert_eq!(run::recover(&t.ctx).await, 1);
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(run.error.as_deref(), Some("interrupted"));
}

/// I2: a run that has waited 24 h for an unavailable agent fails with
/// `agent_unavailable`, raises one Critical `backup.failed`, and the
/// schedule moves on; before that it stays queued silently.
#[tokio::test]
async fn agent_unavailable_for_a_day_fails_the_run_once() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    let mut c = t.st.db.acquire().await.unwrap();
    plans::set_next_run_at(&mut c, SELF_PLAN_ID, Some(now(&t) - 60))
        .await
        .unwrap();
    drop(c);
    t.rec.down.store(true, Ordering::SeqCst);
    assert_eq!(run::tick(&t.ctx).await, Tick::Unavailable);
    // Just under a day: still queued, no event.
    t.clock.advance(24 * 3600 - 120);
    assert_eq!(run::tick(&t.ctx).await, Tick::Unavailable);
    assert_eq!(t.sink.count("backup.failed"), 0);

    t.clock.advance(600);
    let ticked = run::tick(&t.ctx).await;
    let Tick::Ran(run_id, RunState::Failed) = ticked else {
        panic!("expected a failed run, got {ticked:?}");
    };
    let run = get_run(&t, &run_id).await;
    assert_eq!(run.error.as_deref(), Some("agent_unavailable"));
    assert_eq!(t.sink.count("backup.failed"), 1);
    let sev = t.sink.events.lock().unwrap()[0].2;
    assert_eq!(sev, Severity::Critical);
    let mut c = t.st.db.acquire().await.unwrap();
    let next = plans::next_run_at(&mut c, SELF_PLAN_ID)
        .await
        .unwrap()
        .unwrap();
    drop(c);
    assert!(next > now(&t), "the schedule moved on");
    // Nothing else is queued, and no second event.
    assert_eq!(run::tick(&t.ctx).await, Tick::Idle);
    assert_eq!(t.sink.count("backup.failed"), 1);
}

/// I2: an unexpected reply to `WorkerStart` fails the run; it is not
/// "the agent is unavailable" (which would requeue it).
#[tokio::test]
async fn unexpected_worker_start_reply_fails_the_run() {
    let t = setup().await;
    add_local(&t.st.db, "aio-ops", "local-default").await;
    t.rec.odd_start.store(true, Ordering::SeqCst);
    let run_id = queue(&t, RunTrigger::Manual).await;
    let state = run::execute(&t.ctx, &run_id).await;
    assert_eq!(state, RunState::Failed);
    let run = get_run(&t, &run_id).await;
    assert!(
        run.error
            .as_deref()
            .unwrap_or_default()
            .contains("unexpected reply"),
        "{:?}",
        run.error
    );
}

/// M9: a destination deleted while the run is going (its run row and
/// snapshot cache cascade away) is skipped when its result arrives: the
/// run does not fail with a foreign-key error, and the other destination's
/// result counts.
#[tokio::test]
async fn a_destination_deleted_mid_run_is_skipped() {
    use aio_ops_backup::worker_proto::{ServerMsg, WorkerMsg, read_frame, write_frame};
    use aio_ops_proto::secret::SecretBytes;

    let t = setup().await;
    let a = add_local(&t.st.db, "aio-ops", "local-default").await;
    let b = add_local(&t.st.db, "extra", "Second disk").await;
    let run_id = queue(&t, RunTrigger::Manual).await;
    let (db, sock, rid_) = (t.st.db.clone(), t.sock.clone(), run_id.clone());
    let (gone, saved_a) = (b.clone(), saved(vec![]));
    let saved_b = saved(vec![]).1;
    let keep_a = saved_a.0.clone();
    let worker = tokio::spawn(async move {
        let job = loop {
            let j: Option<String> =
                sqlx::query_scalar("SELECT agent_job_id FROM backup_runs WHERE id = ?")
                    .bind(&rid_)
                    .fetch_one(&db)
                    .await
                    .unwrap();
            if let Some(j) = j {
                break j;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let nonce = aio_ops_test_support::fake_worker::wait_nonce(&job, Duration::from_secs(10))
            .await
            .unwrap();
        let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let hello = WorkerMsg::Hello {
            nonce: SecretBytes::from(nonce.expose()),
        };
        write_frame(&mut s, &hello).await.unwrap();
        let Some(ServerMsg::Job(spec)) = read_frame::<_, ServerMsg>(&mut s).await.unwrap() else {
            panic!("no job spec");
        };
        // The owner deletes the second destination while the run goes on.
        let mut c = db.acquire().await.unwrap();
        assert!(destinations::delete(&mut c, &gone).await.unwrap());
        drop(c);
        for d in &spec.destinations {
            let outcome = if d.dest_id == gone {
                saved_b.clone()
            } else {
                saved_a.1.clone()
            };
            let msg = WorkerMsg::DestResult {
                dest_id: d.dest_id.clone(),
                outcome,
            };
            write_frame(&mut s, &msg).await.unwrap();
        }
        write_frame(&mut s, &WorkerMsg::Done).await.unwrap();
    });
    let state = run::execute(&t.ctx, &run_id).await;
    worker.await.unwrap();
    let run = get_run(&t, &run_id).await;
    assert_eq!(state, RunState::Succeeded, "{:?}", run.error);
    let d = run_dests(&t, &run_id).await;
    assert_eq!(d[&a].state, DestState::Ok);
    assert!(!d.contains_key(&b));
    let s = snaps(&t).await;
    assert!(s.iter().any(|s| s.restic_id == keep_a));
    assert!(s.iter().all(|s| s.destination_id != b));
}

/// M9 on the fail path: a run that fails after a destination was deleted
/// mid-run fails cleanly with its own error, not a foreign-key error.
#[tokio::test]
async fn a_failing_run_skips_a_deleted_destination() {
    let t = setup().await;
    let a = add_local(&t.st.db, "aio-ops", "local-default").await;
    let b = add_local(&t.st.db, "extra", "Second disk").await;
    *t.rec.delete_on_start.lock().unwrap() = Some((t.st.db.clone(), b.clone()));
    t.rec.odd_start.store(true, Ordering::SeqCst);
    let run_id = queue(&t, RunTrigger::Manual).await;
    assert_eq!(run::execute(&t.ctx, &run_id).await, RunState::Failed);
    let run = get_run(&t, &run_id).await;
    let err = run.error.unwrap_or_default();
    assert!(err.contains("unexpected reply"), "{err}");
    let d = run_dests(&t, &run_id).await;
    assert_eq!(d[&a].state, DestState::Failed);
    assert!(!d.contains_key(&b));
}
