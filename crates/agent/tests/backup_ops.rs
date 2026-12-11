//! M4a agent backup ops: path rules, job table, staging dirs and the op
//! handlers, with systemd replaced by an in-memory unit backend.

use std::collections::HashMap;
use std::fs;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aio_ops_agent::backup::dirs::{self, Bases, Owner};
use aio_ops_agent::backup::jobs::{JobKind, JobTable};
use aio_ops_agent::backup::unit_spec::{PropValue, UnitSpec, render, unit_name};
use aio_ops_agent::backup::units::{BoxFuture, UnitBackend, UnitError, UnitStatus};
use aio_ops_agent::backup::{self, State, paths};
use aio_ops_agent::{AgentCtx, AgentRoots, Peer};
use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, JobState, LocalRepo, Source, WorkerKind, WorkerStart,
};
use aio_ops_proto::rooted::RootedPath;
use aio_ops_proto::secret::SecretBytes;

const JOB: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3X";
const JOB2: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3Y";
const PEER: Peer = Peer { uid: 0 };
const EXE: &str = "/usr/local/bin/aio-ops";

/// What a unit was started with: its spec and everything read from stdin.
#[derive(Debug, Clone)]
struct Started {
    spec: UnitSpec,
    stdin: String,
}

/// systemd stand-in: records starts and stops and serves unit states set by
/// the test. A started unit reads `active/running`; a stopped one vanishes.
#[derive(Debug, Default)]
struct FakeUnits {
    unavailable: bool,
    fail_start: bool,
    /// `status` fails with a D-Bus error (not `NotFound`).
    fail_status: bool,
    started: Mutex<Vec<Started>>,
    stopped: Mutex<Vec<String>>,
    reset: Mutex<Vec<String>>,
    units: Mutex<HashMap<String, UnitStatus>>,
}

fn unit_status(active: &str, sub: &str, result: &str, code: i32, status: i32) -> UnitStatus {
    UnitStatus {
        active_state: active.into(),
        sub_state: sub.into(),
        result: result.into(),
        exec_main_code: code,
        exec_main_status: status,
        memory_peak: Some(123),
    }
}

impl FakeUnits {
    fn set(&self, name: &str, st: UnitStatus) {
        self.units.lock().unwrap().insert(name.to_owned(), st);
    }
    fn started(&self) -> Vec<Started> {
        self.started.lock().unwrap().clone()
    }
}

impl UnitBackend for FakeUnits {
    fn start<'a>(
        &'a self,
        spec: &'a UnitSpec,
        stdin: OwnedFd,
    ) -> BoxFuture<'a, Result<(), UnitError>> {
        Box::pin(async move {
            if self.unavailable {
                return Err(UnitError::Unavailable);
            }
            if self.fail_start {
                return Err(UnitError::Call("org.freedesktop.DBus.Error.Failed".into()));
            }
            let mut text = String::new();
            fs::File::from(stdin).read_to_string(&mut text).unwrap();
            self.set(
                &spec.name,
                unit_status("active", "running", "success", 0, 0),
            );
            self.started.lock().unwrap().push(Started {
                spec: spec.clone(),
                stdin: text,
            });
            Ok(())
        })
    }
    fn stop<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), UnitError>> {
        Box::pin(async move {
            if self.unavailable {
                return Err(UnitError::Unavailable);
            }
            self.stopped.lock().unwrap().push(name.to_owned());
            self.units
                .lock()
                .unwrap()
                .remove(name)
                .map(|_| ())
                .ok_or(UnitError::NotFound)
        })
    }
    fn status<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<UnitStatus, UnitError>> {
        Box::pin(async move {
            if self.unavailable {
                return Err(UnitError::Unavailable);
            }
            if self.fail_status {
                return Err(UnitError::Call("org.freedesktop.DBus.Error.NoReply".into()));
            }
            self.units
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .ok_or(UnitError::NotFound)
        })
    }
    fn reset_failed<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), UnitError>> {
        Box::pin(async move {
            self.reset.lock().unwrap().push(name.to_owned());
            self.units.lock().unwrap().remove(name);
            Ok(())
        })
    }
}

fn rp(root_id: u16, rel: &str) -> RootedPath {
    RootedPath {
        root_id,
        rel: rel.into(),
    }
}

fn reason(e: &AgentError) -> (&str, &str) {
    match e {
        AgentError::Refused(r) => (r.reason.as_str(), r.detail.as_str()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn roots_with_backup(backup_roots: Vec<PathBuf>) -> AgentRoots {
    AgentRoots {
        backup_roots,
        ..AgentRoots::default()
    }
}

/// Temp bases owned by the test user (whose ids stand in for root and
/// `aio-ops`), mode 0755.
fn temp_bases(t: &Path) -> Bases {
    fs::create_dir_all(t).unwrap();
    let me = fs::metadata(t).unwrap();
    let b = Bases {
        self_copy: t.join("self-copy"),
        restore: t.join("restore"),
        self_copy_owner: Owner::Ids(me.uid(), me.gid()),
        repo_owner: Owner::Ids(me.uid(), me.gid()),
        base_owner_uid: me.uid(),
        local_key: t.join("local.key"),
        config: t.join("config.toml"),
    };
    for d in [&b.self_copy, &b.restore] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Key bytes built at run time.
    let key: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(7) ^ 0x3c).collect();
    fs::write(&b.local_key, key).unwrap();
    fs::write(&b.config, b"[server]\n").unwrap();
    b
}

fn ctx_with(roots: AgentRoots, bases: Bases) -> AgentCtx {
    ctx_with_units(roots, bases, Arc::new(FakeUnits::default()))
}

fn ctx_with_units(roots: AgentRoots, bases: Bases, units: Arc<FakeUnits>) -> AgentCtx {
    let mut ctx = AgentCtx::new(roots.clone());
    ctx.backup = State::with_parts(&roots, bases, Some(PathBuf::from(EXE)), units);
    ctx
}

async fn run(ctx: &AgentCtx, op: BackupOp) -> Result<BackupResult, AgentError> {
    backup::handle(ctx, &PEER, op).await
}

#[test]
fn paths_refused_table() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let outside = t.path().join("outside");
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("d")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root.join("a/f"), b"x").unwrap();
    fs::write(outside.join("x"), b"x").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
    std::os::unix::fs::symlink("a/f", root.join("lnk")).unwrap();
    let roots = roots_with_backup(vec![
        root.clone(),
        PathBuf::from("/var/lib/docker"),
        PathBuf::from("/home"),
    ]);

    // Syntax, escapes and symlinks: all `path_denied`.
    for (p, detail) in [
        (rp(0, ".."), "invalid"),
        (rp(0, "a/../a/f"), "invalid"),
        (rp(0, "/etc/passwd"), "invalid"),
        (rp(0, "a\0f"), "invalid"),
        (rp(0, ""), "invalid"),
        (rp(0, "out/x"), "symlink_or_escape"),
        (rp(0, "lnk"), "symlink_or_escape"),
        (rp(0, "missing"), "not_found"),
        (rp(9, "a/f"), "unknown_root"),
    ] {
        let e = paths::resolve(&roots, &p).unwrap_err();
        assert_eq!(reason(&e), ("path_denied", detail), "{p:?}");
    }

    // Deny list inside a root: refused before the filesystem is touched, so
    // the detail is `deny_list` whether or not the path exists on this host.
    for p in [
        rp(1, "containers/x"),
        rp(1, "volumes/v"),
        rp(1, "volumes/v/config.json"),
        rp(2, "a/.ssh/k"),
    ] {
        let e = paths::resolve(&roots, &p).unwrap_err();
        assert_eq!(reason(&e), ("path_denied", "deny_list"), "{p:?}");
    }
    // A volume's `_data` passes the deny check (it may still not exist here).
    match paths::resolve(&roots, &rp(1, "volumes/v/_data/f")) {
        Ok(_) => {}
        Err(e) => assert_ne!(reason(&e).1, "deny_list", "{e:?}"),
    }

    // Accepted: a file and a directory, returned canonical.
    let canon = fs::canonicalize(&root).unwrap();
    assert_eq!(
        paths::resolve(&roots, &rp(0, "a/f")).unwrap(),
        canon.join("a/f")
    );
    assert_eq!(
        paths::resolve(&roots, &rp(0, "d")).unwrap(),
        canon.join("d")
    );
    assert_eq!(
        paths::resolve(&roots, &rp(0, "./d//")).unwrap(),
        canon.join("d")
    );
}

#[test]
fn deny_predicate_table() {
    for (p, denied) in [
        ("/var/lib/docker/volumes/v/_data/f", false),
        ("/var/lib/docker/volumes/v/_data", false),
        ("/var/lib/docker/volumes/v", true),
        ("/var/lib/docker/volumes/v/x", true),
        ("/var/lib/docker/volumes", true),
        ("/var/lib/docker/containers/x", true),
        ("/var/lib/docker", true),
        ("/var/lib/dockerx/f", false),
        ("/home/a/.ssh/k", true),
        ("/home/a/code", false),
        ("/var/lib/aio-ops/aio-ops.db", true),
        ("/etc/aio-ops/config.toml", true),
        ("/root/x", true),
        ("/run/x", true),
        ("/etc/credstore/k", true),
        ("/etc/credstore.encrypted/k", true),
        ("/etc/credstorex", false),
        ("/srv/app", false),
    ] {
        assert_eq!(paths::denied(Path::new(p)), denied, "{p}");
    }
    assert_eq!(
        paths::BACKUP_DENY,
        &[
            "/run",
            "/etc/credstore",
            "/etc/credstore.encrypted",
            "/var/lib/docker"
        ]
    );
}

#[tokio::test]
async fn roots_reports_config_order() {
    let t = tempfile::tempdir().unwrap();
    let roots = AgentRoots {
        backup_roots: vec![
            PathBuf::from("/srv"),
            PathBuf::from("/opt/b"),
            PathBuf::from("/home"),
        ],
        local_repo_roots: vec![
            PathBuf::from("/var/backups/aio-ops"),
            PathBuf::from("/mnt/x"),
        ],
        ..AgentRoots::default()
    };
    let ctx = ctx_with(roots, temp_bases(t.path()));
    let BackupResult::Roots {
        backup_roots,
        local_repo_roots,
        deny,
    } = run(&ctx, BackupOp::BackupRoots).await.unwrap()
    else {
        panic!("expected Roots");
    };
    assert_eq!(backup_roots, ["/srv", "/opt/b", "/home"]);
    assert_eq!(local_repo_roots, ["/var/backups/aio-ops", "/mnt/x"]);
    for d in [
        "/var/lib/aio-ops",
        "/etc/aio-ops",
        "/home/*/.ssh",
        "/run",
        "/var/lib/docker",
    ] {
        assert!(deny.iter().any(|x| x == d), "{d} in {deny:?}");
    }
}

#[test]
fn third_job_busy() {
    let t = JobTable::new();
    let w = t.try_start(JOB, JobKind::Worker).unwrap();
    let d = t.try_start(JOB2, JobKind::Dump).unwrap();
    let e = t
        .try_start("01JF3Q9V7K2M4N6P8R0S1T2W3Z", JobKind::Dump)
        .unwrap_err();
    assert_eq!(e, AgentError::Busy);
    drop(d);
    let d2 = t
        .try_start("01JF3Q9V7K2M4N6P8R0S1T2W3Z", JobKind::Dump)
        .unwrap();
    assert_eq!(t.kind(JOB), Some(JobKind::Worker));
    drop((w, d2));
    assert_eq!(t.kind(JOB), None);
}

#[test]
fn second_worker_busy() {
    let t = JobTable::new();
    let w = t.try_start(JOB, JobKind::Worker).unwrap();
    assert_eq!(
        t.try_start(JOB2, JobKind::Worker).unwrap_err(),
        AgentError::Busy
    );
    // The same job id twice is refused, not queued.
    let e = t.try_start(JOB, JobKind::Dump).unwrap_err();
    assert_eq!(reason(&e).0, "job_exists");
    // The guard is Send + 'static: a watcher task can own it.
    let h = std::thread::spawn(move || drop(w));
    h.join().unwrap();
    assert!(t.try_start(JOB2, JobKind::Worker).is_ok());
}

#[tokio::test]
async fn staging_remove_only_under_bases() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(t.path());
    let outside = t.path().join("outside");
    fs::create_dir_all(outside.join(JOB)).unwrap();
    fs::write(outside.join(JOB).join("keep"), b"x").unwrap();
    fs::create_dir_all(bases.restore.join(JOB).join("sub")).unwrap();
    fs::write(bases.restore.join(JOB).join("sub/f"), b"x").unwrap();
    fs::create_dir_all(bases.self_copy.join(JOB)).unwrap();
    fs::write(bases.self_copy.join(JOB).join("aio-ops.db"), b"x").unwrap();
    fs::create_dir_all(bases.self_copy.join(JOB2)).unwrap();
    // A symlinked job dir: the link goes, its target stays.
    std::os::unix::fs::symlink(outside.join(JOB), bases.restore.join(JOB2)).unwrap();
    let ctx = ctx_with(AgentRoots::default(), bases.clone());

    let op = |j: &str| BackupOp::StagingRemove { job_id: j.into() };
    assert_eq!(run(&ctx, op(JOB)).await.unwrap(), BackupResult::Done);
    assert!(!bases.restore.join(JOB).exists());
    assert!(!bases.self_copy.join(JOB).exists());
    assert!(bases.self_copy.join(JOB2).is_dir());
    assert!(outside.join(JOB).join("keep").is_file());
    // Idempotent.
    assert_eq!(run(&ctx, op(JOB)).await.unwrap(), BackupResult::Done);
    assert_eq!(run(&ctx, op(JOB2)).await.unwrap(), BackupResult::Done);
    assert!(fs::symlink_metadata(bases.restore.join(JOB2)).is_err());
    assert!(!bases.self_copy.join(JOB2).exists());
    assert!(outside.join(JOB).join("keep").is_file());

    for bad in ["../outside", "abc", "", "01jf3q9v7k2m4n6p8r0s1t2w3x"] {
        let e = run(&ctx, op(bad)).await.unwrap_err();
        assert!(matches!(e, AgentError::BadRequest(_)), "{bad:?}: {e:?}");
    }
    assert!(outside.join(JOB).join("keep").is_file());

    // A running job's dirs are not removed.
    fs::create_dir_all(bases.restore.join(JOB)).unwrap();
    let _g = ctx.backup.jobs().try_start(JOB, JobKind::Worker).unwrap();
    let e = run(&ctx, op(JOB)).await.unwrap_err();
    assert_eq!(reason(&e).0, "job_running");
    assert!(bases.restore.join(JOB).is_dir());
}

#[tokio::test]
async fn self_copy_prepare_0700_and_never_twice() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(t.path());
    let dir = dirs::prepare_self_copy(&bases, JOB).unwrap();
    assert_eq!(dir, bases.self_copy.join(JOB));
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&dir), 0o700);
    fs::write(dir.join("aio-ops.db"), b"x").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    // A replay is refused and leaves the dir alone (C1: a sealed dir must
    // never be handed back to the server).
    assert_eq!(
        reason(&dirs::prepare_self_copy(&bases, JOB).unwrap_err()).0,
        "self_copy_exists"
    );
    assert_eq!(mode(&dir), 0o755);
    assert!(dir.join("aio-ops.db").is_file());

    let ctx = ctx_with(AgentRoots::default(), bases.clone());
    let op = |j: &str| BackupOp::SelfCopyPrepare { job_id: j.into() };
    assert_eq!(run(&ctx, op(JOB2)).await.unwrap(), BackupResult::Done);
    assert_eq!(mode(&bases.self_copy.join(JOB2)), 0o700);
    assert!(matches!(
        run(&ctx, op("../x")).await.unwrap_err(),
        AgentError::BadRequest(_)
    ));

    // A symlink or a file in place of the job dir is refused.
    let target = t.path().join("elsewhere");
    fs::create_dir_all(&target).unwrap();
    let j3 = "01JF3Q9V7K2M4N6P8R0S1T2W30";
    let before = mode(&target);
    std::os::unix::fs::symlink(&target, bases.self_copy.join(j3)).unwrap();
    assert!(dirs::prepare_self_copy(&bases, j3).is_err());
    assert_eq!(mode(&target), before);
    let j4 = "01JF3Q9V7K2M4N6P8R0S1T2W31";
    fs::write(bases.self_copy.join(j4), b"x").unwrap();
    assert!(dirs::prepare_self_copy(&bases, j4).is_err());

    // The production owner is never skipped: an unknown user is an error.
    let named = Bases {
        self_copy_owner: Owner::Named("aio-ops-no-such-user-m4a".into()),
        ..bases
    };
    assert!(matches!(
        dirs::prepare_self_copy(&named, "01JF3Q9V7K2M4N6P8R0S1T2W32").unwrap_err(),
        AgentError::Internal(_)
    ));
}

fn worker_start(
    job_id: &str,
    sources: Vec<Source>,
    local_repos: Vec<LocalRepo>,
    n: usize,
) -> BackupOp {
    BackupOp::WorkerStart(WorkerStart {
        job_id: job_id.into(),
        kind: WorkerKind::Backup,
        sources,
        local_repos,
        include_local_key: false,
        nonce: SecretBytes::from(nonce(n)),
    })
}

/// A nonce built at run time.
fn nonce(n: usize) -> Vec<u8> {
    (0..n).map(|i| i as u8 ^ 0x5a).collect()
}

fn repo(name: &str) -> LocalRepo {
    LocalRepo {
        root_id: 0,
        name: name.into(),
    }
}

/// A backup root with an `app` dir and a local repo root (0711), both
/// owned by the test user.
fn worker_roots(t: &Path) -> AgentRoots {
    let root = t.join("root");
    let repos = t.join("repos");
    fs::create_dir_all(root.join("app")).unwrap();
    fs::create_dir_all(&repos).unwrap();
    fs::set_permissions(&repos, fs::Permissions::from_mode(0o711)).unwrap();
    AgentRoots {
        backup_roots: vec![root],
        local_repo_roots: vec![repos],
        ..AgentRoots::default()
    }
}

fn app() -> Vec<Source> {
    vec![Source::Path(rp(0, "app"))]
}

async fn status(ctx: &AgentCtx, job_id: &str) -> JobState {
    match run(
        ctx,
        BackupOp::JobStatus {
            job_id: job_id.into(),
        },
    )
    .await
    .unwrap()
    {
        BackupResult::Job(s) => s,
        other => panic!("expected Job, got {other:?}"),
    }
}

async fn cancel(ctx: &AgentCtx, job_id: &str) -> Result<BackupResult, AgentError> {
    run(
        ctx,
        BackupOp::JobCancel {
            job_id: job_id.into(),
        },
    )
    .await
}

/// Let the unit watcher poll: yield to it and advance the paused clock in
/// steps until it has recorded an outcome for `job_id`.
async fn let_watcher_poll(ctx: &AgentCtx, job_id: &str) {
    for _ in 0..20 {
        if ctx.backup.jobs().outcome(job_id).is_some() {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(500)).await;
    }
    panic!("watcher recorded no outcome for {job_id}");
}

fn binds(spec: &UnitSpec, prop: &str) -> Vec<String> {
    match spec.get(prop) {
        Some(PropValue::Binds(b)) => b.iter().map(|b| b.0.clone()).collect(),
        other => panic!("{prop}: {other:?}"),
    }
}

#[tokio::test]
async fn worker_start_starts_the_sandboxed_unit() {
    let t = tempfile::tempdir().unwrap();
    let roots = worker_roots(t.path());
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(
        roots.clone(),
        temp_bases(&t.path().join("b")),
        units.clone(),
    );

    let got = run(&ctx, worker_start(JOB, app(), vec![repo("main")], 32))
        .await
        .unwrap();
    assert_eq!(got, BackupResult::Started { job_id: JOB.into() });
    let started = units.started();
    assert_eq!(started.len(), 1);
    let s = &started[0];
    assert_eq!(s.spec.name, unit_name(JOB));

    // The nonce reaches the worker's stdin as hex plus a newline, and only
    // there.
    let hex: String = nonce(32).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(s.stdin, format!("{hex}\n"));
    assert!(!render(&s.spec).to_ascii_lowercase().contains(&hex));

    // Canonical source bound read-only, the new repo dir bound read-write.
    let app_dir = fs::canonicalize(roots.backup_roots[0].join("app")).unwrap();
    assert!(binds(&s.spec, "BindReadOnlyPaths").contains(&app_dir.to_string_lossy().into_owned()));
    let repo_dir = roots.local_repo_roots[0].join("main");
    assert!(binds(&s.spec, "BindPaths").contains(&repo_dir.to_string_lossy().into_owned()));
    assert_eq!(fs::metadata(&repo_dir).unwrap().mode() & 0o7777, 0o700);
    assert!(matches!(
        s.spec.get("ExecStart"),
        Some(PropValue::Exec(e)) if e[0].0 == EXE
    ));
    assert!(matches!(s.spec.get("AllowedCPUs"), Some(PropValue::Bytes(b)) if !b.is_empty()));

    // The job holds the worker slot.
    assert_eq!(ctx.backup.jobs().kind(JOB), Some(JobKind::Worker));
    assert_eq!(status(&ctx, JOB).await.state, JobPhase::Running);
    let e = run(&ctx, worker_start(JOB2, app(), vec![], 32))
        .await
        .unwrap_err();
    assert_eq!(e, AgentError::Busy);
    assert_eq!(units.started().len(), 1);
}

#[tokio::test]
async fn worker_outcome_comes_from_the_unit_and_is_kept() {
    let t = tempfile::tempdir().unwrap();
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(
        worker_roots(t.path()),
        temp_bases(&t.path().join("b")),
        units.clone(),
    );
    tokio::time::pause();

    run(&ctx, worker_start(JOB, app(), vec![], 32))
        .await
        .unwrap();
    units.set(
        &unit_name(JOB),
        unit_status("active", "exited", "success", 1, 0),
    );
    let_watcher_poll(&ctx, JOB).await;
    let s = status(&ctx, JOB).await;
    assert_eq!(
        (s.state, s.exit_status, s.memory_peak_bytes),
        (JobPhase::Succeeded, Some(0), Some(123))
    );
    // The ended unit is released, the slot is free, staging may go.
    assert!(units.stopped.lock().unwrap().contains(&unit_name(JOB)));
    assert_eq!(ctx.backup.jobs().running(), 0);
    let op = BackupOp::StagingRemove { job_id: JOB.into() };
    assert_eq!(run(&ctx, op).await.unwrap(), BackupResult::Done);
    // The outcome stays readable.
    assert_eq!(status(&ctx, JOB).await.state, JobPhase::Succeeded);

    // A failing worker: its exit status, and the failed unit is reset.
    run(&ctx, worker_start(JOB2, app(), vec![], 32))
        .await
        .unwrap();
    units.set(
        &unit_name(JOB2),
        unit_status("failed", "failed", "exit-code", 1, 3),
    );
    let_watcher_poll(&ctx, JOB2).await;
    let s = status(&ctx, JOB2).await;
    assert_eq!((s.state, s.exit_status), (JobPhase::Failed, Some(3)));
    assert!(units.reset.lock().unwrap().contains(&unit_name(JOB2)));
}

#[tokio::test]
async fn worker_cancel_stops_the_unit() {
    let t = tempfile::tempdir().unwrap();
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(
        worker_roots(t.path()),
        temp_bases(&t.path().join("b")),
        units.clone(),
    );
    tokio::time::pause();

    run(&ctx, worker_start(JOB, app(), vec![], 32))
        .await
        .unwrap();
    assert_eq!(cancel(&ctx, JOB).await.unwrap(), BackupResult::Done);
    assert_eq!(*units.stopped.lock().unwrap(), [unit_name(JOB)]);
    let_watcher_poll(&ctx, JOB).await;
    assert_eq!(status(&ctx, JOB).await.state, JobPhase::Cancelled);
    assert_eq!(cancel(&ctx, JOB).await.unwrap(), BackupResult::Done);
    assert_eq!(units.stopped.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unknown_jobs_and_units_left_by_an_earlier_agent() {
    let t = tempfile::tempdir().unwrap();
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(AgentRoots::default(), temp_bases(t.path()), units.clone());
    let s = status(&ctx, JOB).await;
    assert_eq!((s.job_id.as_str(), s.state), (JOB, JobPhase::Unknown));
    assert_eq!(cancel(&ctx, JOB).await.unwrap(), BackupResult::Done);
    for op in [
        BackupOp::JobStatus {
            job_id: "bad".into(),
        },
        BackupOp::JobCancel {
            job_id: "bad".into(),
        },
    ] {
        assert!(matches!(
            run(&ctx, op).await.unwrap_err(),
            AgentError::BadRequest(_)
        ));
    }

    // An ended unit nobody watched: reported, recorded and released.
    units.set(
        &unit_name(JOB2),
        unit_status("active", "exited", "success", 1, 0),
    );
    let s = status(&ctx, JOB2).await;
    assert_eq!((s.state, s.exit_status), (JobPhase::Succeeded, Some(0)));
    assert!(units.stopped.lock().unwrap().contains(&unit_name(JOB2)));
    assert!(ctx.backup.jobs().outcome(JOB2).is_some());

    // A running one is taken over: it holds the worker slot again.
    let j3 = "01JF3Q9V7K2M4N6P8R0S1T2W30";
    units.set(
        &unit_name(j3),
        unit_status("active", "running", "success", 0, 0),
    );
    assert_eq!(status(&ctx, j3).await.state, JobPhase::Running);
    assert_eq!(ctx.backup.jobs().kind(j3), Some(JobKind::Worker));
}

#[tokio::test]
async fn worker_start_without_systemd_refuses_and_frees_the_slot() {
    let t = tempfile::tempdir().unwrap();
    let roots = worker_roots(t.path());
    let bases = temp_bases(&t.path().join("b"));
    let units = Arc::new(FakeUnits {
        unavailable: true,
        ..FakeUnits::default()
    });
    let ctx = ctx_with_units(roots.clone(), bases.clone(), units.clone());
    let e = run(&ctx, worker_start(JOB, app(), vec![], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e).0, "systemd_unavailable");
    assert_eq!(ctx.backup.jobs().running(), 0);
    // A running worker cannot be stopped without systemd: say so.
    let _g = ctx.backup.jobs().try_start(JOB2, JobKind::Worker).unwrap();
    assert_eq!(
        reason(&cancel(&ctx, JOB2).await.unwrap_err()).0,
        "systemd_unavailable"
    );

    // No resolved binary: refused before any slot is taken.
    let mut ctx = AgentCtx::new(roots.clone());
    ctx.backup = State::with_parts(&roots, bases, None, Arc::new(FakeUnits::default()));
    let e = run(&ctx, worker_start(JOB, app(), vec![], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e).0, "systemd_unavailable");
    assert_eq!(ctx.backup.jobs().running(), 0);
}

#[tokio::test]
async fn worker_start_validates_its_inputs() {
    let t = tempfile::tempdir().unwrap();
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(
        worker_roots(t.path()),
        temp_bases(&t.path().join("b")),
        units.clone(),
    );
    let with = |f: &dyn Fn(&mut WorkerStart)| {
        let BackupOp::WorkerStart(mut w) = worker_start(JOB, app(), vec![], 32) else {
            unreachable!()
        };
        f(&mut w);
        BackupOp::WorkerStart(w)
    };
    let bad = [
        worker_start("bad", app(), vec![], 32),
        worker_start(JOB, app(), vec![], 31),
        worker_start(JOB, app(), vec![repo("Main")], 32),
        worker_start(
            JOB,
            vec![Source::SelfData { job_id: "x".into() }],
            vec![],
            32,
        ),
        // The local key only with a SelfData source.
        with(&|w| w.include_local_key = true),
        // A backup needs a source; a probe takes none.
        worker_start(JOB, vec![], vec![], 32),
        with(&|w| w.kind = WorkerKind::Probe),
    ];
    for op in bad {
        let e = run(&ctx, op).await.unwrap_err();
        assert!(matches!(e, AgentError::BadRequest(_)), "{e:?}");
    }
    let unknown_repo_root = LocalRepo {
        root_id: 7,
        name: "main".into(),
    };
    let e = run(&ctx, worker_start(JOB, app(), vec![unknown_repo_root], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), ("path_denied", "unknown_root"));
    for (rel, detail) in [("nope/../x", "invalid"), ("missing", "not_found")] {
        let e = run(
            &ctx,
            worker_start(JOB, vec![Source::Path(rp(0, rel))], vec![], 32),
        )
        .await
        .unwrap_err();
        assert_eq!(reason(&e), ("path_denied", detail));
    }
    assert_eq!(ctx.backup.jobs().running(), 0);
    assert!(units.started().is_empty());

    // A probe with only a repo starts, with no capabilities.
    let probe = with(&|w| {
        w.kind = WorkerKind::Probe;
        w.sources.clear();
        w.local_repos = vec![repo("main")];
    });
    run(&ctx, probe).await.unwrap();
    assert_eq!(
        units.started()[0].spec.get("AmbientCapabilities"),
        Some(&PropValue::U64(0))
    );
}

#[tokio::test]
async fn busy_retries_do_not_burn_rate_limit_tokens() {
    let t = tempfile::tempdir().unwrap();
    let roots = worker_roots(t.path());
    let bases = temp_bases(&t.path().join("b"));
    let ctx = ctx_with(roots.clone(), bases.clone());
    let g = ctx.backup.jobs().try_start(JOB2, JobKind::Worker).unwrap();
    for _ in 0..10 {
        let e = run(&ctx, worker_start(JOB, app(), vec![], 32))
            .await
            .unwrap_err();
        assert_eq!(e, AgentError::Busy);
    }
    drop(g);
    assert!(matches!(
        run(&ctx, worker_start(JOB, app(), vec![], 32)).await,
        Ok(BackupResult::Started { .. })
    ));

    // Real attempts do take tokens: six failed starts empty the bucket, and
    // each one frees its slot.
    let failing = Arc::new(FakeUnits {
        fail_start: true,
        ..FakeUnits::default()
    });
    let ctx = ctx_with_units(roots, bases, failing.clone());
    for _ in 0..6 {
        let e = run(&ctx, worker_start(JOB, app(), vec![], 32))
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Internal(_)), "{e:?}");
        assert_eq!(ctx.backup.jobs().running(), 0);
    }
    let e = run(&ctx, worker_start(JOB, app(), vec![], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e).0, "rate_limited");
    assert_eq!(ctx.backup.jobs().running(), 0);
    // Each failed start was followed by a best-effort stop of its unit.
    assert_eq!(*failing.stopped.lock().unwrap(), vec![unit_name(JOB); 6]);
}

/// A base swapped for a symlink, a foreign-owned base or a base others can
/// write is refused by both ops, and the target is untouched.
#[test]
fn untrusted_bases_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let good = temp_bases(&t.path().join("good"));
    let target = t.path().join("target");
    fs::create_dir_all(target.join(JOB)).unwrap();
    fs::write(target.join(JOB).join("keep"), b"x").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

    let link = t.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let symlinked = Bases {
        self_copy: link.clone(),
        restore: link,
        ..good.clone()
    };
    let foreign = Bases {
        base_owner_uid: good.base_owner_uid.wrapping_add(1),
        self_copy: target.clone(),
        restore: target.clone(),
        ..good.clone()
    };
    let open = t.path().join("open");
    fs::create_dir_all(open.join(JOB)).unwrap();
    fs::write(open.join(JOB).join("keep"), b"x").unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let writable = Bases {
        self_copy: open.clone(),
        restore: open.clone(),
        ..good.clone()
    };
    for b in [&symlinked, &foreign, &writable] {
        let e = dirs::remove_job_dirs(b, JOB).unwrap_err();
        assert!(matches!(e, AgentError::Internal(_)), "{b:?}: {e:?}");
        let e = dirs::prepare_self_copy(b, JOB2).unwrap_err();
        assert!(matches!(e, AgentError::Internal(_)), "{b:?}: {e:?}");
    }
    assert!(target.join(JOB).join("keep").is_file());
    assert!(!target.join(JOB2).exists());
    assert!(open.join(JOB).join("keep").is_file());
    assert!(!open.join(JOB2).exists());

    // The normal path still works and is idempotent.
    for _ in 0..2 {
        dirs::prepare_self_copy(&good, JOB).unwrap();
        dirs::remove_job_dirs(&good, JOB).unwrap();
    }
}

fn self_start(job_id: &str, include_local_key: bool) -> BackupOp {
    BackupOp::WorkerStart(WorkerStart {
        job_id: job_id.into(),
        kind: WorkerKind::Backup,
        sources: vec![Source::SelfData {
            job_id: job_id.into(),
        }],
        local_repos: vec![],
        include_local_key,
        nonce: SecretBytes::from(nonce(32)),
    })
}

/// C1: a server that plants a symlink as `self-copy/<job>/aio-ops.db` must
/// not make the root agent bind the link's target into the worker, and a
/// second `SelfCopyPrepare` must not hand an existing job dir back.
#[tokio::test]
async fn self_copy_symlinked_db_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(&t.path().join("b"));
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(AgentRoots::default(), bases.clone(), units.clone());
    let secret = t.path().join("root-only");
    fs::write(&secret, b"x").unwrap();

    let prep = BackupOp::SelfCopyPrepare { job_id: JOB.into() };
    run(&ctx, prep.clone()).await.unwrap();
    let dir = bases.self_copy.join(JOB);
    std::os::unix::fs::symlink(&secret, dir.join("aio-ops.db")).unwrap();
    let e = run(&ctx, self_start(JOB, false)).await.unwrap_err();
    assert_eq!(reason(&e).0, "path_denied", "{e:?}");
    assert!(units.started().is_empty());
    assert_eq!(ctx.backup.jobs().running(), 0);

    // A repeat prepare of an existing job dir is refused.
    let e = run(&ctx, prep).await.unwrap_err();
    assert_eq!(reason(&e).0, "self_copy_exists", "{e:?}");
}

/// A job id, what to plant in its dir, and whether to ask for the key.
type Plant<'a> = (&'a str, &'a dyn Fn(&Path), bool);

fn ro_pairs(spec: &UnitSpec) -> Vec<(String, String)> {
    match spec.get("BindReadOnlyPaths") {
        Some(PropValue::Binds(b)) => b.iter().map(|b| (b.0.clone(), b.1.clone())).collect(),
        other => panic!("BindReadOnlyPaths: {other:?}"),
    }
}

/// C1: what a `SelfData` start accepts and binds. The job dir is sealed
/// (base owner, 0700) before its entries are read; only a regular,
/// single-link `aio-ops.db` passes; the local key is copied into the
/// sealed dir and the copy is bound, never the live path; a planted or
/// symlinked key, a symlinked config, a FIFO and a hard link are refused.
#[tokio::test]
async fn self_data_start_seals_the_job_dir_and_copies_the_key() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(&t.path().join("b"));
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(AgentRoots::default(), bases.clone(), units.clone());
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().mode() & 0o7777;
    let prepare = |j: &str| {
        let d = dirs::prepare_self_copy(&bases, j).unwrap();
        fs::write(d.join("aio-ops.db"), b"db").unwrap();
        d
    };

    // The good path, with the key and a planted `local.key` symlink that
    // must be replaced, not written through.
    let dir = prepare(JOB);
    let victim = t.path().join("victim");
    fs::write(&victim, b"keep").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("local.key")).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    run(&ctx, self_start(JOB, true)).await.unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
    let copy = dir.join("local.key");
    assert!(fs::symlink_metadata(&copy).unwrap().file_type().is_file());
    assert_eq!(mode(&copy), 0o600);
    assert_eq!(
        fs::read(&copy).unwrap(),
        fs::read(&bases.local_key).unwrap()
    );
    let pairs = ro_pairs(&units.started()[0].spec);
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let db = s(&dir.join("aio-ops.db"));
    assert!(pairs.contains(&(db.clone(), db)));
    assert!(pairs.contains(&(s(&bases.config), "/etc/aio-ops/config.toml".into())));
    assert!(pairs.contains(&(s(&copy), "/var/lib/aio-ops/local.key".into())));
    assert!(!pairs.iter().any(|p| p.0 == s(&bases.local_key)));
    // The worker slot stays taken: check the bad cases on a fresh agent.
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(AgentRoots::default(), bases.clone(), units.clone());

    // The copy keeps the live key's owner and times.
    let (lm, cm) = (
        fs::metadata(&bases.local_key).unwrap(),
        fs::metadata(&copy).unwrap(),
    );
    assert_eq!((cm.uid(), cm.gid()), (lm.uid(), lm.gid()));
    assert_eq!((cm.mtime(), cm.mtime_nsec()), (lm.mtime(), lm.mtime_nsec()));

    // Each bad case is refused with `path_denied` and starts nothing.
    let other = t.path().join("other");
    fs::write(&other, b"x").unwrap();
    let cases: [Plant; 5] = [
        (
            "01JF3Q9V7K2M4N6P8R0S1T2W41",
            &|d: &Path| {
                fs::remove_file(d.join("aio-ops.db")).unwrap();
                nix::unistd::mkfifo(
                    &d.join("aio-ops.db"),
                    nix::sys::stat::Mode::from_bits_truncate(0o600),
                )
                .unwrap();
            },
            false,
        ),
        (
            "01JF3Q9V7K2M4N6P8R0S1T2W42",
            &|d: &Path| {
                fs::remove_file(d.join("aio-ops.db")).unwrap();
                fs::hard_link(&other, d.join("aio-ops.db")).unwrap();
            },
            false,
        ),
        (
            "01JF3Q9V7K2M4N6P8R0S1T2W43",
            &|d: &Path| {
                fs::remove_file(d.join("aio-ops.db")).unwrap();
                fs::create_dir(d.join("aio-ops.db")).unwrap();
            },
            false,
        ),
        (
            "01JF3Q9V7K2M4N6P8R0S1T2W44",
            &|_: &Path| {
                fs::remove_file(&bases.local_key).unwrap();
                std::os::unix::fs::symlink(&other, &bases.local_key).unwrap();
            },
            true,
        ),
        (
            "01JF3Q9V7K2M4N6P8R0S1T2W45",
            &|_: &Path| {
                fs::remove_file(&bases.config).unwrap();
                std::os::unix::fs::symlink(&other, &bases.config).unwrap();
            },
            false,
        ),
    ];
    for (job, plant, key) in cases {
        let d = prepare(job);
        plant(&d);
        let e = run(&ctx, self_start(job, key)).await.unwrap_err();
        assert_eq!(reason(&e).0, "path_denied", "{job}: {e:?}");
        assert_eq!(ctx.backup.jobs().running(), 0, "{job}");
    }
    assert!(units.started().is_empty());

    // A SelfData source naming another job is refused outright.
    let BackupOp::WorkerStart(mut w) = self_start(JOB2, false) else {
        unreachable!()
    };
    w.sources = vec![Source::SelfData { job_id: JOB.into() }];
    let e = run(&ctx, BackupOp::WorkerStart(w)).await.unwrap_err();
    assert!(matches!(e, AgentError::BadRequest(_)), "{e:?}");
}

/// I3: for a job the table does not hold (an agent restart), only a unit
/// systemd does not know is `Unknown`; any other bus error is an agent
/// error, so the server never takes a live worker for gone.
#[tokio::test]
async fn job_status_bus_error_is_not_unknown() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(&t.path().join("b"));
    for (units, want) in [
        (
            FakeUnits {
                fail_status: true,
                ..FakeUnits::default()
            },
            "internal",
        ),
        (
            FakeUnits {
                unavailable: true,
                ..FakeUnits::default()
            },
            "systemd_unavailable",
        ),
    ] {
        let ctx = ctx_with_units(AgentRoots::default(), bases.clone(), Arc::new(units));
        let e = run(&ctx, BackupOp::JobStatus { job_id: JOB.into() })
            .await
            .unwrap_err();
        match (&e, want) {
            (AgentError::Internal(_), "internal") => {}
            (AgentError::Refused(r), w) if r.reason == w => {}
            _ => panic!("want {want}, got {e:?}"),
        }
        assert!(ctx.backup.jobs().outcome(JOB).is_none());
    }
    // NotFound is still the definitive `Unknown`.
    let ctx = ctx_with(AgentRoots::default(), bases);
    assert_eq!(status(&ctx, JOB).await.state, JobPhase::Unknown);
}

/// C1: `SelfCopyPrepare` refuses a job the agent still holds or has kept,
/// even when its dir is gone (removed by `StagingRemove`).
#[tokio::test]
async fn self_copy_prepare_refuses_a_known_job() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(&t.path().join("b"));
    let units = Arc::new(FakeUnits::default());
    let ctx = ctx_with_units(AgentRoots::default(), bases.clone(), units.clone());
    // An ended unit the agent reads and keeps the outcome of.
    units.set(
        &unit_name(JOB2),
        unit_status("active", "exited", "success", 1, 0),
    );
    assert_eq!(status(&ctx, JOB2).await.state, JobPhase::Succeeded);
    assert!(ctx.backup.jobs().outcome(JOB2).is_some());
    assert!(!bases.self_copy.join(JOB2).exists());
    let e = run(
        &ctx,
        BackupOp::SelfCopyPrepare {
            job_id: JOB2.into(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e).0, "self_copy_exists", "{e:?}");
    assert!(!bases.self_copy.join(JOB2).exists());
}
