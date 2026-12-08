//! M4a agent backup ops: path rules, job table, staging dirs and the op
//! handlers that need no systemd.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aio_ops_agent::backup::dirs::{self, Bases, Owner};
use aio_ops_agent::backup::jobs::{JobKind, JobTable};
use aio_ops_agent::backup::{self, State, paths};
use aio_ops_agent::{AgentCtx, AgentRoots, Peer};
use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, LocalRepo, Source, WorkerKind, WorkerStart,
};
use aio_ops_proto::rooted::RootedPath;
use aio_ops_proto::secret::SecretBytes;

const JOB: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3X";
const JOB2: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3Y";
const PEER: Peer = Peer { uid: 0 };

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
        base_owner_uid: me.uid(),
    };
    for d in [&b.self_copy, &b.restore] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
    }
    b
}

fn ctx_with(roots: AgentRoots, bases: Bases) -> AgentCtx {
    let mut ctx = AgentCtx::new(roots.clone());
    ctx.backup = State::with_bases(&roots, bases);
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
async fn self_copy_prepare_idempotent_0700() {
    let t = tempfile::tempdir().unwrap();
    let bases = temp_bases(t.path());
    let dir = dirs::prepare_self_copy(&bases, JOB).unwrap();
    assert_eq!(dir, bases.self_copy.join(JOB));
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&dir), 0o700);
    fs::write(dir.join("aio-ops.db"), b"x").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    // A replay keeps the contents and restores the mode.
    assert_eq!(dirs::prepare_self_copy(&bases, JOB).unwrap(), dir);
    assert_eq!(mode(&dir), 0o700);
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
        dirs::prepare_self_copy(&named, JOB).unwrap_err(),
        AgentError::Internal(_)
    ));
}

#[tokio::test]
async fn job_status_and_cancel() {
    let t = tempfile::tempdir().unwrap();
    let ctx = ctx_with(AgentRoots::default(), temp_bases(t.path()));
    let status = |j: &str| BackupOp::JobStatus { job_id: j.into() };
    let cancel = |j: &str| BackupOp::JobCancel { job_id: j.into() };
    let BackupResult::Job(s) = run(&ctx, status(JOB)).await.unwrap() else {
        panic!("expected Job");
    };
    assert_eq!((s.job_id.as_str(), s.state), (JOB, JobPhase::Unknown));
    assert_eq!(run(&ctx, cancel(JOB)).await.unwrap(), BackupResult::Done);
    for op in [status("bad"), cancel("bad")] {
        assert!(matches!(
            run(&ctx, op).await.unwrap_err(),
            AgentError::BadRequest(_)
        ));
    }

    let _g = ctx.backup.jobs().try_start(JOB, JobKind::Worker).unwrap();
    let BackupResult::Job(s) = run(&ctx, status(JOB)).await.unwrap() else {
        panic!("expected Job");
    };
    assert_eq!(s.state, JobPhase::Running);
    // No systemd connection yet: a worker cannot be stopped, so say so.
    let e = run(&ctx, cancel(JOB)).await.unwrap_err();
    assert_eq!(reason(&e).0, "systemd_unavailable");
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
        nonce: SecretBytes::from((0..n).map(|i| i as u8 ^ 0x5a).collect::<Vec<u8>>()),
    })
}

#[tokio::test]
async fn worker_start_validates_then_refuses_without_systemd() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    fs::create_dir_all(root.join("app")).unwrap();
    let roots = roots_with_backup(vec![root]);
    let ctx = ctx_with(roots, temp_bases(t.path()));
    let repo = |name: &str| LocalRepo {
        root_id: 0,
        name: name.into(),
    };
    let src = vec![
        Source::Path(rp(0, "app")),
        Source::SelfData { job_id: JOB.into() },
    ];

    let e = run(&ctx, worker_start(JOB, src.clone(), vec![repo("main")], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e).0, "systemd_unavailable");
    let bad = [
        worker_start("bad", src.clone(), vec![], 32),
        worker_start(JOB, src.clone(), vec![], 31),
        worker_start(JOB, src.clone(), vec![repo("Main")], 32),
        worker_start(
            JOB,
            vec![Source::SelfData { job_id: "x".into() }],
            vec![],
            32,
        ),
    ];
    for op in bad {
        assert!(matches!(
            run(&ctx, op).await.unwrap_err(),
            AgentError::BadRequest(_)
        ));
    }
    let e = run(
        &ctx,
        worker_start(JOB, vec![Source::Path(rp(0, "nope/../x"))], vec![], 32),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e).0, "path_denied");
}

#[tokio::test]
async fn worker_start_unknown_repo_root_and_rate_limit() {
    let t = tempfile::tempdir().unwrap();
    let ctx = ctx_with(AgentRoots::default(), temp_bases(t.path()));
    let unknown_repo_root = LocalRepo {
        root_id: 7,
        name: "main".into(),
    };
    let e = run(&ctx, worker_start(JOB, vec![], vec![unknown_repo_root], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), ("path_denied", "unknown_root"));
    for _ in 0..5 {
        let e = run(&ctx, worker_start(JOB, vec![], vec![], 32))
            .await
            .unwrap_err();
        assert_eq!(reason(&e).0, "systemd_unavailable");
    }
    // Six calls so far: the 6/min bucket is empty.
    let e = run(&ctx, worker_start(JOB, vec![], vec![], 32))
        .await
        .unwrap_err();
    assert_eq!(reason(&e).0, "rate_limited");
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
