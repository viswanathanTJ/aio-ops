//! The worker against the in-process Task 9 server half (`serve`) and fs
//! destinations in a temp dir. `M4_TEST_SCRATCH` sets the base directory
//! (default: the system temp dir). Passwords and nonces are random and built
//! at run time.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket::{ServeOptions, WorkerEvent, WorkerJobs, serve};
use aio_ops_backup::worker_proto::{
    DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec, KeepSpec, ServerMsg, WorkerMsg,
    read_frame, write_frame,
};
use aio_ops_backup_engine::{
    DestinationConfig, EngineError, KeepPolicy, Progress, RepoEngine, RepoHandle, RusticEngine,
    SnapshotInfo, SnapshotOutcome, SnapshotRequest,
};
use aio_ops_backup_worker::{WorkerExit, run_worker_with};
use aio_ops_proto::secret::SecretString;
use tokio::net::UnixListener;

// ---------------------------------------------------------------- helpers

fn hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn password() -> SecretString {
    SecretString::from(hex(16))
}

struct Harness {
    tmp: tempfile::TempDir,
    socket: PathBuf,
    registry: Arc<NonceRegistry>,
    jobs: Arc<WorkerJobs>,
    src: PathBuf,
}

impl Harness {
    async fn new() -> Self {
        let base =
            std::env::var_os("M4_TEST_SCRATCH").map_or_else(std::env::temp_dir, PathBuf::from);
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("aio-m4a-worker-")
            .tempdir_in(base)
            .unwrap();
        let socket = tmp.path().join("backup.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let registry = Arc::new(NonceRegistry::new(Arc::new(aio_ops_core::SystemClock)));
        let jobs = Arc::new(WorkerJobs::new());
        let uid = fs::metadata(tmp.path()).unwrap().uid();
        let mut opts = ServeOptions::new(uid);
        opts.hello_timeout = Duration::from_secs(5);
        tokio::spawn(serve(listener, registry.clone(), jobs.clone(), opts));
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        fs::write(src.join("sub/b.txt"), b"beta").unwrap();
        fs::write(src.join("skip.log"), b"log").unwrap();
        Self {
            tmp,
            socket,
            registry,
            jobs,
            src,
        }
    }

    fn cache(&self) -> PathBuf {
        self.tmp.path().join("cache")
    }

    fn local(&self, name: &str) -> JobDestination {
        JobDestination {
            dest_id: name.to_string(),
            config: DestinationWire::Local {
                path: self.tmp.path().join(name),
            },
        }
    }

    fn spec(&self, pw: &SecretString, dests: Vec<JobDestination>) -> JobSpec {
        JobSpec {
            job_id: ulid::Ulid::generate().to_string(),
            kind: JobKind::Backup,
            password: pw.clone(),
            destinations: dests,
            sources: vec![self.src.clone()],
            excludes: vec!["*.log".to_string()],
            deny: vec![self.src.join("sub").to_string_lossy().into_owned()],
            tags: vec!["plan:01JTESTPLAN".to_string(), "self".to_string()],
            keep: None,
        }
    }

    /// Runs one job: offers `spec`, starts the worker with its nonce on
    /// stdin, and collects the server-side events. `cancel_on_connect`
    /// cancels the job as soon as the worker has the spec.
    async fn run(
        &self,
        spec: JobSpec,
        engine: &dyn RepoEngine,
        cancel_on_connect: bool,
    ) -> (WorkerExit, Vec<WorkerEvent>) {
        let nonce = NonceRegistry::generate().unwrap();
        self.registry.register(&spec.job_id, *nonce);
        let mut link = self.jobs.offer(spec).unwrap();
        let collector = tokio::spawn(async move {
            let mut events = Vec::new();
            while let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_secs(60), link.recv()).await
            {
                if cancel_on_connect && ev == WorkerEvent::Connected {
                    link.cancel();
                }
                events.push(ev);
            }
            events
        });
        let line = format!(
            "{}\n",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let exit = run_worker_with(line.as_bytes(), &self.socket, engine, &self.cache()).await;
        (exit, collector.await.unwrap())
    }
}

fn results(events: &[WorkerEvent]) -> Vec<(String, DestOutcome)> {
    events
        .iter()
        .filter_map(|e| match e {
            WorkerEvent::DestResult { dest_id, outcome } => {
                Some((dest_id.clone(), outcome.clone()))
            }
            _ => None,
        })
        .collect()
}

/// `RusticEngine`, recording every snapshot request.
#[derive(Default)]
struct Recording {
    reqs: Mutex<Vec<SnapshotRequest>>,
    forgets: Mutex<Vec<(String, KeepPolicy)>>,
}

#[async_trait::async_trait]
impl RepoEngine for Recording {
    async fn open_or_init(
        &self,
        cfg: &DestinationConfig,
        password: &SecretString,
        cache_dir: &Path,
    ) -> Result<RepoHandle, EngineError> {
        RusticEngine.open_or_init(cfg, password, cache_dir).await
    }
    async fn snapshot(
        &self,
        repo: &RepoHandle,
        req: &SnapshotRequest,
        p: &dyn Progress,
    ) -> Result<SnapshotOutcome, EngineError> {
        self.reqs.lock().unwrap().push(req.clone());
        RusticEngine.snapshot(repo, req, p).await
    }
    async fn forget(
        &self,
        repo: &RepoHandle,
        group_tag: &str,
        keep: &KeepPolicy,
    ) -> Result<Vec<String>, EngineError> {
        self.forgets
            .lock()
            .unwrap()
            .push((group_tag.to_string(), *keep));
        RusticEngine.forget(repo, group_tag, keep).await
    }
    async fn snapshots(
        &self,
        repo: &RepoHandle,
        tag: Option<&str>,
    ) -> Result<Vec<SnapshotInfo>, EngineError> {
        RusticEngine.snapshots(repo, tag).await
    }
    async fn restore(
        &self,
        repo: &RepoHandle,
        restic_id: &str,
        target: &Path,
        p: &dyn Progress,
    ) -> Result<(), EngineError> {
        RusticEngine.restore(repo, restic_id, target, p).await
    }
    async fn key_add(&self, repo: &RepoHandle, new: &SecretString) -> Result<(), EngineError> {
        RusticEngine.key_add(repo, new).await
    }
    async fn key_remove_others(&self, repo: &RepoHandle) -> Result<(), EngineError> {
        RusticEngine.key_remove_others(repo).await
    }
    async fn repo_id(&self, repo: &RepoHandle) -> Result<String, EngineError> {
        RusticEngine.repo_id(repo).await
    }
}

/// An engine whose snapshot waits for the cancel flag, so the cancel test
/// does not race a real snapshot.
struct Gated;

#[async_trait::async_trait]
impl RepoEngine for Gated {
    async fn open_or_init(
        &self,
        cfg: &DestinationConfig,
        password: &SecretString,
        cache_dir: &Path,
    ) -> Result<RepoHandle, EngineError> {
        RusticEngine.open_or_init(cfg, password, cache_dir).await
    }
    async fn snapshot(
        &self,
        _repo: &RepoHandle,
        _req: &SnapshotRequest,
        p: &dyn Progress,
    ) -> Result<SnapshotOutcome, EngineError> {
        for _ in 0..1000 {
            if p.cancelled() {
                return Err(EngineError::Cancelled);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the cancel never reached the engine");
    }
    async fn forget(
        &self,
        _repo: &RepoHandle,
        _group_tag: &str,
        _keep: &KeepPolicy,
    ) -> Result<Vec<String>, EngineError> {
        Err(EngineError::Io("backend gone".into()))
    }
    async fn snapshots(
        &self,
        repo: &RepoHandle,
        tag: Option<&str>,
    ) -> Result<Vec<SnapshotInfo>, EngineError> {
        RusticEngine.snapshots(repo, tag).await
    }
    async fn restore(
        &self,
        repo: &RepoHandle,
        restic_id: &str,
        target: &Path,
        p: &dyn Progress,
    ) -> Result<(), EngineError> {
        RusticEngine.restore(repo, restic_id, target, p).await
    }
    async fn key_add(&self, repo: &RepoHandle, new: &SecretString) -> Result<(), EngineError> {
        RusticEngine.key_add(repo, new).await
    }
    async fn key_remove_others(&self, repo: &RepoHandle) -> Result<(), EngineError> {
        RusticEngine.key_remove_others(repo).await
    }
    async fn repo_id(&self, repo: &RepoHandle) -> Result<String, EngineError> {
        RusticEngine.repo_id(repo).await
    }
}

fn saved_id(o: &DestOutcome) -> String {
    match o {
        DestOutcome::Saved { restic_id, .. } => restic_id.clone(),
        other => panic!("expected Saved, got {other:?}"),
    }
}

// ------------------------------------------------------------------ tests

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_snapshots_each_destination_in_order() {
    let h = Harness::new().await;
    let pw = password();
    let engine = Recording::default();
    let spec = h.spec(&pw, vec![h.local("one"), h.local("two"), h.local("three")]);
    let (exit, events) = h.run(spec, &engine, false).await;
    assert_eq!(exit, WorkerExit::Ok);
    assert_eq!(u8::from(exit), 0);
    assert_eq!(events.first(), Some(&WorkerEvent::Connected));
    assert_eq!(events.last(), Some(&WorkerEvent::Done));
    let res = results(&events);
    let ids: Vec<&str> = res.iter().map(|(d, _)| d.as_str()).collect();
    assert_eq!(ids, ["one", "two", "three"]);
    for (_, o) in &res {
        let DestOutcome::Saved {
            files, error_count, ..
        } = o
        else {
            panic!("expected Saved, got {o:?}");
        };
        // a.txt only: *.log is excluded and sub/ is denied.
        assert_eq!(*files, 1, "{o:?}");
        assert_eq!(*error_count, 0);
    }
    // The snapshot group convention and excludes plus deny.
    let reqs = engine.reqs.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    for r in reqs.iter() {
        assert_eq!(r.host, "aio-ops");
        assert_eq!(r.parent_by_tags, ["plan:01JTESTPLAN"]);
        assert_eq!(r.tags, ["plan:01JTESTPLAN", "self"]);
        assert!(r.excludes.contains(&"*.log".to_string()));
        assert!(
            r.excludes
                .contains(&h.src.join("sub").to_string_lossy().into_owned())
        );
    }
    // No keep policy: forget never runs.
    assert!(engine.forgets.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_destination_error_does_not_stop_the_next() {
    let h = Harness::new().await;
    let pw = password();
    // A repo path beneath a regular file cannot be created, even as root.
    fs::write(h.tmp.path().join("file"), b"x").unwrap();
    let bad = JobDestination {
        dest_id: "bad".into(),
        config: DestinationWire::Local {
            path: h.tmp.path().join("file/repo"),
        },
    };
    let spec = h.spec(&pw, vec![bad, h.local("good")]);
    let (exit, events) = h.run(spec, &RusticEngine, false).await;
    assert_eq!(exit, WorkerExit::Failed);
    assert_eq!(u8::from(exit), 3);
    let res = results(&events);
    assert_eq!(res.len(), 2);
    assert_eq!(res[0].0, "bad");
    assert!(
        matches!(
            &res[0].1,
            DestOutcome::Failed {
                auth_expired: false,
                ..
            }
        ),
        "{:?}",
        res[0].1
    );
    assert_eq!(res[1].0, "good");
    saved_id(&res[1].1);
    assert_eq!(events.last(), Some(&WorkerEvent::Done));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unchanged_reported_without_snapshot() {
    let h = Harness::new().await;
    let pw = password();
    let (exit, events) = h
        .run(h.spec(&pw, vec![h.local("one")]), &RusticEngine, false)
        .await;
    assert_eq!(exit, WorkerExit::Ok);
    let first = saved_id(&results(&events)[0].1);
    let engine = Recording::default();
    let mut spec = h.spec(&pw, vec![h.local("one")]);
    spec.keep = Some(KeepSpec {
        last: 1,
        ..KeepSpec::default()
    });
    let (exit, events) = h.run(spec, &engine, false).await;
    assert_eq!(exit, WorkerExit::Ok);
    assert_eq!(results(&events)[0].1, DestOutcome::Unchanged);
    // Forget runs only after Saved.
    assert!(engine.forgets.lock().unwrap().is_empty());
    let cfg = DestinationConfig::Local {
        path: h.tmp.path().join("one"),
    };
    let repo = RusticEngine
        .open_or_init(&cfg, &pw, &h.cache())
        .await
        .unwrap();
    let snaps = RusticEngine.snapshots(&repo, None).await.unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].restic_id, first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forget_runs_after_saved_on_the_plan_group() {
    let h = Harness::new().await;
    let pw = password();
    let mut spec = h.spec(&pw, vec![h.local("one")]);
    spec.keep = Some(KeepSpec {
        last: 1,
        ..KeepSpec::default()
    });
    let (_, events) = h.run(spec.clone(), &RusticEngine, false).await;
    let first = saved_id(&results(&events)[0].1);
    fs::write(h.src.join("a.txt"), b"changed").unwrap();
    let engine = Recording::default();
    spec.job_id = ulid::Ulid::generate().to_string();
    let (exit, events) = h.run(spec, &engine, false).await;
    assert_eq!(exit, WorkerExit::Ok);
    let DestOutcome::Saved { forgotten, .. } = &results(&events)[0].1 else {
        panic!("expected Saved");
    };
    assert_eq!(forgotten, &[first]);
    let forgets = engine.forgets.lock().unwrap();
    assert_eq!(forgets.len(), 1);
    assert_eq!(forgets[0].0, "plan:01JTESTPLAN");
    assert_eq!(forgets[0].1.last, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forget_error_fails_the_destination_and_names_the_snapshot() {
    let h = Harness::new().await;
    let pw = password();
    let mut spec = h.spec(&pw, vec![h.local("one")]);
    spec.keep = Some(KeepSpec {
        last: 1,
        ..KeepSpec::default()
    });
    // A real snapshot, then a failing forget.
    struct SaveThenFailForget(Recording);
    #[async_trait::async_trait]
    impl RepoEngine for SaveThenFailForget {
        async fn open_or_init(
            &self,
            cfg: &DestinationConfig,
            password: &SecretString,
            cache_dir: &Path,
        ) -> Result<RepoHandle, EngineError> {
            self.0.open_or_init(cfg, password, cache_dir).await
        }
        async fn snapshot(
            &self,
            repo: &RepoHandle,
            req: &SnapshotRequest,
            p: &dyn Progress,
        ) -> Result<SnapshotOutcome, EngineError> {
            self.0.snapshot(repo, req, p).await
        }
        async fn forget(
            &self,
            _repo: &RepoHandle,
            _group_tag: &str,
            _keep: &KeepPolicy,
        ) -> Result<Vec<String>, EngineError> {
            Err(EngineError::Io("backend gone".into()))
        }
        async fn snapshots(
            &self,
            repo: &RepoHandle,
            tag: Option<&str>,
        ) -> Result<Vec<SnapshotInfo>, EngineError> {
            self.0.snapshots(repo, tag).await
        }
        async fn restore(
            &self,
            repo: &RepoHandle,
            restic_id: &str,
            target: &Path,
            p: &dyn Progress,
        ) -> Result<(), EngineError> {
            self.0.restore(repo, restic_id, target, p).await
        }
        async fn key_add(&self, repo: &RepoHandle, new: &SecretString) -> Result<(), EngineError> {
            self.0.key_add(repo, new).await
        }
        async fn key_remove_others(&self, repo: &RepoHandle) -> Result<(), EngineError> {
            self.0.key_remove_others(repo).await
        }
        async fn repo_id(&self, repo: &RepoHandle) -> Result<String, EngineError> {
            self.0.repo_id(repo).await
        }
    }
    let (exit, events) = h
        .run(spec, &SaveThenFailForget(Recording::default()), false)
        .await;
    assert_eq!(exit, WorkerExit::Failed);
    let DestOutcome::Failed {
        auth_expired,
        error,
        saved,
    } = &results(&events)[0].1
    else {
        panic!("expected Failed");
    };
    assert!(!auth_expired);
    assert!(error.contains("forget failed"), "{error}");
    let saved = saved
        .as_ref()
        .expect("the saved snapshot travels with the failure");
    // The snapshot exists; its id is in the error.
    let cfg = DestinationConfig::Local {
        path: h.tmp.path().join("one"),
    };
    let repo = RusticEngine
        .open_or_init(&cfg, &pw, &h.cache())
        .await
        .unwrap();
    let snaps = RusticEngine.snapshots(&repo, None).await.unwrap();
    assert_eq!(snaps.len(), 1);
    assert!(error.contains(&snaps[0].restic_id), "{error}");
    assert_eq!(saved.restic_id, snaps[0].restic_id);
    assert!(saved.files >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_frame_stops_and_reports_cancelled() {
    let h = Harness::new().await;
    let pw = password();
    let engine = Gated;
    let spec = h.spec(&pw, vec![h.local("one"), h.local("two")]);
    let (exit, events) = h.run(spec, &engine, true).await;
    assert_eq!(exit, WorkerExit::Failed);
    let res = results(&events);
    assert_eq!(res.len(), 2, "{events:?}");
    for (_, o) in &res {
        let DestOutcome::Failed {
            auth_expired,
            error,
            saved: None,
        } = o
        else {
            panic!("expected Failed, got {o:?}");
        };
        assert!(!auth_expired);
        assert_eq!(error, "cancelled");
    }
    assert_eq!(events.last(), Some(&WorkerEvent::Done));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_nonce_exits_2() {
    let h = Harness::new().await;
    let pw = password();
    let spec = h.spec(&pw, vec![h.local("one")]);
    let nonce = NonceRegistry::generate().unwrap();
    h.registry.register(&spec.job_id, *nonce);
    let _link = h.jobs.offer(spec).unwrap();
    // Another nonce than the registered one.
    let line = format!("{}\n", hex(32));
    let exit = run_worker_with(line.as_bytes(), &h.socket, &RusticEngine, &h.cache()).await;
    assert_eq!(exit, WorkerExit::Protocol);
    assert_eq!(u8::from(exit), 2);
    // Malformed stdin never reaches the socket.
    for bad in [String::new(), "zz\n".to_string(), format!("{}\n", hex(31))] {
        let exit = run_worker_with(bad.as_bytes(), &h.socket, &RusticEngine, &h.cache()).await;
        assert_eq!(exit, WorkerExit::Protocol);
    }
    // A missing socket is a protocol error too.
    let exit = run_worker_with(
        format!("{}\n", hex(32)).as_bytes(),
        &h.tmp.path().join("absent.sock"),
        &RusticEngine,
        &h.cache(),
    )
    .await;
    assert_eq!(exit, WorkerExit::Protocol);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_error_sets_auth_expired() {
    let h = Harness::new().await;
    // The repo exists with another password.
    let cfg = DestinationConfig::Local {
        path: h.tmp.path().join("one"),
    };
    RusticEngine
        .open_or_init(&cfg, &password(), &h.cache())
        .await
        .unwrap();
    let (exit, events) = h
        .run(
            h.spec(&password(), vec![h.local("one")]),
            &RusticEngine,
            false,
        )
        .await;
    assert_eq!(exit, WorkerExit::Failed);
    assert!(
        matches!(
            &results(&events)[0].1,
            DestOutcome::Failed {
                auth_expired: true,
                ..
            }
        ),
        "{events:?}"
    );
}

/// A server that sends the job and then closes the stream: end of stream
/// cancels the job like a `Cancel` frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_eof_after_job_cancels() {
    let h = Harness::new().await;
    let pw = password();
    let spec = h.spec(&pw, vec![h.local("one"), h.local("two")]);
    let raw = h.tmp.path().join("raw.sock");
    let listener = UnixListener::bind(&raw).unwrap();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let hello: Option<WorkerMsg> = read_frame(&mut s).await.unwrap();
        assert!(matches!(hello, Some(WorkerMsg::Hello { .. })));
        write_frame(&mut s, &ServerMsg::Job(spec)).await.unwrap();
        // Dropped here: end of stream.
    });
    let line = format!("{}\n", hex(32));
    let exit = run_worker_with(line.as_bytes(), &raw, &Gated, &h.cache()).await;
    server.await.unwrap();
    assert_eq!(exit, WorkerExit::Failed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netguard_refuses_a_link_local_endpoint() {
    let h = Harness::new().await;
    let pw = password();
    let secret = hex(12);
    let s3 = JobDestination {
        dest_id: "s3".into(),
        config: DestinationWire::S3 {
            endpoint: "http://169.254.169.254/bucket".into(),
            region: "us-east-1".into(),
            bucket: "b".into(),
            prefix: "p".into(),
            access_key: SecretString::from(hex(8)),
            secret_key: SecretString::from(secret.as_str()),
        },
    };
    let (exit, events) = h
        .run(h.spec(&pw, vec![s3, h.local("one")]), &RusticEngine, false)
        .await;
    assert_eq!(exit, WorkerExit::Failed);
    let res = results(&events);
    let DestOutcome::Failed { error, .. } = &res[0].1 else {
        panic!("expected Failed, got {:?}", res[0].1);
    };
    assert!(error.contains("blocked"), "{error}");
    assert!(
        !error.contains("169.254"),
        "the endpoint is not echoed: {error}"
    );
    assert!(!error.contains(&secret));
    saved_id(&res[1].1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_opens_or_initialises_only() {
    let h = Harness::new().await;
    let pw = password();
    let engine = Recording::default();
    let mut spec = h.spec(&pw, vec![h.local("one")]);
    spec.kind = JobKind::Probe;
    spec.sources.clear();
    let (exit, events) = h.run(spec, &engine, false).await;
    assert_eq!(exit, WorkerExit::Ok);
    assert_eq!(results(&events)[0].1, DestOutcome::Unchanged);
    assert!(engine.reqs.lock().unwrap().is_empty());
    assert!(h.tmp.path().join("one/config").is_file());
}
